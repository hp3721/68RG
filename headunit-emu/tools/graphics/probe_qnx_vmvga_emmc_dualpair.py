"""Run the existing integrated QNX probe beside stock A14 Linux in one namespace.

Host orchestration only. Both QEMU guests retain the proven socket Ethernet
link and factory MAC/IP pair. No firmware image is writable. The Linux disks
must first be made by prepare_stock_linux_pair_disks.sh.
"""

import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time


HOST_PATH_ORDER = (b"firstMeterDrawing", b"netsvc_started", b"mount_basefs_done",
                   b"audio_initialized", b"ocpbridge_i2c_done")
HOST_PATHS = frozenset(HOST_PATH_ORDER)
PATH_EVENT = re.compile(rb"GR86_TRACE_PATH t=\d+ errno=(\d+) /dev/shmem/platform/([a-zA-Z0-9_]+)\r*\n")
CHECK_EVENT = re.compile(rb"(?m)^GR86_HOST_CHECK_[0-9a-f]{24}=([01]{5})\r*\n")


def observed_host_paths(serial):
    """Follow the real A14 guestos-setup marker sequence on the QNX peer.

    The observer only prints changes, so remember a later loss of a path.
    Unfinished, missing or failed observations never establish readiness.
    """
    # A negative sweep can invalidate an older observation. Never fill a
    # missing event using positive bits from a partial sweep.
    lost = {}
    if b"GR86_HOST_CHECK_" in serial:
        for sweep in CHECK_EVENT.finditer(serial):
            for name, bit in zip(HOST_PATH_ORDER, sweep[1]):
                if bit == ord("0"):
                    lost[name] = sweep.end()
    present = set()
    for event in PATH_EVENT.finditer(serial):
        name = event[2]
        if name in HOST_PATHS:
            if event[1] == b"0" and event.start() >= lost.get(name, 0):
                present.add(name)
            else:
                present.discard(name)
    return present


def host_devices_ready(serial):
    return observed_host_paths(serial) == HOST_PATHS


def boot_sample(path):
    """A Docker bind mount can report ENODATA while QNX appends a log.

    Leave that single observation empty. The enclosing poll still requires
    complete markers from this run, a live guest and the original deadline.
    """
    try:
        return path.read_bytes()
    except OSError as exc:
        if exc.errno in (errno.ENOENT, getattr(errno, "ENODATA", -1)):
            return b""
        raise


class HostRecheck:
    """One outstanding read-only sweep, scoped to the current peer directory."""

    def __init__(self):
        self.progress = None
        self.next_try = 0
        self.pending = None
        self.expires = 0

    def observe(self, log, serial, present, now, deadline):
        if not serial or now >= deadline:
            return False
        runner = log.parent.parent / "qnx-runner.log"
        if self.progress is None and not re.search(
                rb"(?m)^GR86_QNX_STOCK_SCRIPTS_LAUNCHED=1\r?\n", boot_sample(runner)):
            return False
        if present != self.progress:
            self.progress = present
            self.next_try = now + 20
        if self.pending:
            peer, token, offset = self.pending
            if peer != log.parent:
                raise RuntimeError("QNX peer changed during host check")
            if now < self.expires:
                # Match one complete shell response and the serial owner's
                # confirmation. A concurrent or later loss voids this sweep.
                marker = re.compile(rb"(?m)^GR86_HOST_CHECK_" + token + rb"=([01]{5})\r*\n")
                if marker.findall(serial, offset) != [b"11111"]:
                    return False
                if any(m.end() > offset and m[2] in HOST_PATHS and m[1] != b"0"
                       for m in PATH_EVENT.finditer(serial)):
                    return False
                if b"GR86_TRACE_PATH" in serial.rsplit(b"\n", 1)[-1]:
                    return False
                return re.findall(rb"(?m)^GR86_HOST_CHECK_DONE_" + token +
                                  rb"=([01]{5})\r*\n", boot_sample(runner)) == [b"11111"]
            self.pending = None
        if now >= self.next_try and deadline - now >= 2:
            # No shared control request or command text. An empty request
            # in this boot's private directory conveys a nonce and expiry.
            token = os.urandom(12).hex()
            until_ms = int(min(now + 8, deadline) * 1000)
            (log.parent / f"host-check.{token}.{until_ms}").touch(exist_ok=False)
            self.pending = log.parent, token.encode("ascii"), len(serial)
            self.expires = until_ms / 1000
            self.next_try = now + 12
        return False


def await_host_devices(run, qnx, deadline, recheck=False):
    fallback = HostRecheck() if recheck else None
    while (now := time.monotonic()) < deadline:
        if qnx.poll() is not None:
            raise RuntimeError("QNX ended before Linux startup, readiness unknown")
        logs = list(run.glob("qnx-stockpair-vmvga.*/serial.log"))
        if len(logs) > 1:
            raise RuntimeError("ambiguous QNX peer logs")
        if logs:
            serial = boot_sample(logs[0])
            present = observed_host_paths(serial)
            if present == HOST_PATHS:
                return
            if fallback and fallback.observe(logs[0], serial, present, now, deadline):
                if qnx.poll() is not None or time.monotonic() >= fallback.expires:
                    raise RuntimeError("QNX host recheck no longer current")
                print("GR86_DUALPAIR_GUEST_DEVICE_RECHECK=observed", flush=True)
                return
        time.sleep(0.1)
    raise TimeoutError("QNX guest launch markers unknown at probe deadline")


def pipe_ethernet(port, endpoint=None, deadline=None, qnx=None):
    """Relay QEMU's framed Ethernet across Docker's private stdin/stdout pair.

    Use no TTY or host-facing Docker network. QEMU owns both packet endpoints.
    All console diagnostics are on stderr in this mode.
    """
    if endpoint is None:
        conn = socket.create_connection(("127.0.0.1", port))
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    else:
        # Use one real consumer for QEMU's framed stream. A probe connection
        # would bring the guest link up briefly and consume the listener.
        while time.monotonic() < deadline:
            if qnx.poll() is not None:
                raise RuntimeError("QNX exited before the private Ethernet link opened")
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                conn.connect(str(endpoint))
                break
            except (FileNotFoundError, ConnectionRefusedError):
                conn.close()
                time.sleep(0.02)
            except OSError:
                conn.close()
                raise
        else:
            raise TimeoutError("QNX local Ethernet readiness unknown")

    def forward(to_vm):
        try:
            while True:
                data = os.read(0, 65536) if to_vm else conn.recv(65536)
                if not data:
                    break
                if to_vm:
                    conn.sendall(data)
                else:
                    view = memoryview(data)
                    while view:
                        wrote = os.write(1, view)
                        if wrote <= 0:
                            return
                        view = view[wrote:]
        except OSError:
            pass
        finally:
            try:
                conn.shutdown(socket.SHUT_WR if to_vm else socket.SHUT_RD)
            except OSError:
                pass
    for direction in (True, False):
        threading.Thread(target=forward, args=(direction,), daemon=True).start()
    return conn


class LinuxVgaObserver:
    """Read the actual Linux QEMU VGA plane. Never gate a guest on a frame.

    The QMP socket and temporary frame live only in the isolated container.
    This is independent of the QNX VNC console and the guest's PPM writer.
    """
    endpoint = "/tmp/gr86-linux-vga.qmp"
    image = Path("/tmp/gr86-linux-vga.ppm")

    def __init__(self, run: Path):
        self.run = run
        self.previous = None
        self.next_sample = self.start = time.monotonic()
        self.captured = 0

    @staticmethod
    def content(data: bytes) -> str:
        ppm = re.match(rb"\AP6\s+800\s+480\s+255\s", data)
        if not ppm or len(data) - ppm.end() != 800 * 480 * 3:
            return "other_mode"
        pixels = data[ppm.end():]
        if not pixels.strip(b"\x00"):
            return "black"
        # A14's independent drawing checker can change without any app UI.
        if not pixels[3 * 2400:].strip(b"\x00") and all(
                not pixels[i * 2400 + 9:(i + 1) * 2400].strip(b"\x00") for i in range(3)):
            return "corner_only"
        return "other_pixels"

    def sample(self):
        now = time.monotonic()
        if now < self.next_sample:
            return
        # Diagnostic cadence only. The guests make their own startup decisions.
        self.next_sample = now + 2.0
        try:
            self.image.unlink(missing_ok=True)
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(1.5)
                sock.connect(self.endpoint)
                with sock.makefile("rb") as stream:
                    if "QMP" not in json.loads(stream.readline(16384)):
                        raise ValueError("missing QMP greeting")
                    for command in ({"execute": "qmp_capabilities"},
                                    {"execute": "screendump",
                                     "arguments": {"filename": str(self.image), "format": "ppm"}}):
                        sock.sendall(json.dumps(command).encode() + b"\r\n")
                        for _ in range(32):
                            reply = json.loads(stream.readline(16384))
                            if "event" not in reply:
                                if "return" not in reply:
                                    raise ValueError("QMP request failed")
                                break
                        else:
                            raise ValueError("no QMP result")
            if self.image.stat().st_size > 16 * 1024 * 1024:
                raise ValueError("unexpected VGA size")
            data = self.image.read_bytes()
        except (OSError, ValueError, TypeError):
            data = None
        self.record(data, now)

    def record(self, data, now):
        kind = self.content(data) if data is not None else "unknown"
        digest = hashlib.sha256(data).digest() if kind == "other_pixels" else None
        if self.previous == (kind, digest):
            return
        self.previous = kind, digest
        event = {"elapsed_ms": int((now - self.start) * 1000), "content": kind}
        if kind == "other_pixels" and self.captured < 32:
            name = f"linux-vga-{self.captured:02d}.ppm"
            (self.run / name).write_bytes(data)
            event["file"] = name
            self.captured += 1
        with (self.run / "linux-vga.jsonl").open("a", encoding="ascii") as log:
            print(json.dumps(event), file=log)


def listening(port: int) -> bool:
    """Observe the QEMU listener without consuming its sole socket peer."""
    wanted = f"{port:04X}"
    with open("/proc/net/tcp", encoding="ascii") as table:
        next(table)
        for line in table:
            fields = line.split()
            address, found_port = fields[1].split(":")
            if address == "0100007F" and found_port == wanted and fields[3] == "0A":
                return True
    return False


def stop(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def factory_packets(path: Path) -> tuple[set[tuple[str, str]], int, set[str], set[str], set[str]]:
    data = path.read_bytes()
    magic = data[:4]
    if magic not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        raise RuntimeError(f"invalid PCAP: {path}")
    byte_order = "<" if magic == b"\xd4\xc3\xb2\xa1" else ">"
    offset = 24
    arp = set()
    tcp = 0
    proxy = set()
    air = set()
    exfm = set()
    while offset + 16 <= len(data):
        _, _, captured, _ = struct.unpack_from(byte_order + "IIII", data, offset)
        offset += 16
        frame = data[offset:offset + captured]
        offset += captured
        if len(frame) < 42:
            continue
        if frame[12:14] == b"\x08\x06":
            body = frame[14:]
            arp.add((socket.inet_ntoa(body[14:18]), socket.inet_ntoa(body[24:28])))
        elif frame[12:14] == b"\x08\x00" and len(frame) >= 54 and frame[23] == 6:
            tcp += 1
            ip_header_len = (frame[14] & 0x0f) * 4
            tcp_offset = 14 + ip_header_len
            if len(frame) < tcp_offset + 20:
                continue
            src_port, dst_port = struct.unpack_from("!HH", frame, tcp_offset)
            if src_port not in (65432, 65005, 54534) and dst_port not in (65432, 65005, 54534):
                continue
            source = socket.inet_ntoa(frame[26:30])
            dest = socket.inet_ntoa(frame[30:34])
            flags = frame[tcp_offset + 13]
            ip_length = struct.unpack_from("!H", frame, 16)[0]
            tcp_header_len = (frame[tcp_offset + 12] >> 4) * 4
            if src_port == 54534 or dst_port == 54534:
                linux_to_qnx = ((source, dest, dst_port) ==
                                ("172.16.21.3", "172.16.21.2", 54534))
                qnx_to_linux = ((source, dest, src_port) ==
                                ("172.16.21.2", "172.16.21.3", 54534))
                if linux_to_qnx and (flags & 0x02):
                    exfm.add("linux_syn")
                if qnx_to_linux and (flags & 0x12) == 0x12:
                    exfm.add("qnx_synack")
                if qnx_to_linux and (flags & 0x04):
                    exfm.add("qnx_rst")
                if ip_length > ip_header_len + tcp_header_len:
                    if linux_to_qnx:
                        exfm.add("linux_payload")
                    elif qnx_to_linux:
                        exfm.add("qnx_payload")
                continue
            if src_port == 65005 or dst_port == 65005:
                if ((source, dest, dst_port) == ("172.16.21.3", "172.16.21.2", 65005)
                        and (flags & 0x02) != 0):
                    air.add("linux_syn")
                if ((source, dest, src_port) == ("172.16.21.2", "172.16.21.3", 65005)
                        and (flags & 0x12) == 0x12):
                    air.add("qnx_synack")
                if ((source, dest, src_port) == ("172.16.21.2", "172.16.21.3", 65005)
                        and (flags & 0x04)):
                    air.add("qnx_rst")
                if ip_length > ip_header_len + tcp_header_len:
                    if (source, dest, dst_port) == ("172.16.21.3", "172.16.21.2", 65005):
                        air.add("linux_payload")
                    elif (source, dest, src_port) == ("172.16.21.2", "172.16.21.3", 65005):
                        air.add("qnx_payload")
                continue
            if ((source, dest, dst_port) == ("172.16.21.3", "172.16.21.2", 65432)
                    and (flags & 0x02) != 0):
                proxy.add("linux_syn")
            if ((source, dest, src_port) == ("172.16.21.2", "172.16.21.3", 65432)
                    and (flags & 0x12) == 0x12):
                proxy.add("qnx_synack")
            if ip_length > ip_header_len + tcp_header_len:
                proxy.add("payload")
    return arp, tcp, proxy, air, exfm


def main() -> None:
    p = argparse.ArgumentParser()
    for name in ("qemu", "roms", "fhi", "qnx-root", "helper", "host-ifs",
                 "card", "qnx-probe", "linux-kernel", "linux-disks", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--factory-port", type=int, default=18213)
    p.add_argument("--helper-revision", default="unlabeled")
    p.add_argument("--duration", type=int, default=210)
    p.add_argument("--control-dir", type=Path)
    p.add_argument("--session-seconds", type=int, default=900)
    p.add_argument("--qnx-service-gate", action="store_true")
    p.add_argument("--passive-stock-observation", action="store_true")
    p.add_argument("--early-service-observer", action="store_true")
    p.add_argument("--apl-uart-5aee", action="store_true",
                   help="opt-in private QEMU UART and stock QNX ser2/UARTMID observation")
    p.add_argument("--apl-uart-5ac0", action="store_true",
                   help="opt-in second private QEMU UART for stock QNX ser4")
    p.add_argument("--apl-uart-5abc", action="store_true",
                   help="opt-in private meter UART for stock QNX ser3")
    p.add_argument("--integrated-cid", action="store_true")
    p.add_argument("--cid-cache-qemu", action="store_true",
                   help="opt-in host-only QEMU CID mirror console")
    p.add_argument("--expose-cid-cache-viewer", action="store_true",
                   help="bind guest QEMU VNC on container interface for localhost Docker publish")
    p.add_argument("--air-transmitter", action="store_true")
    p.add_argument("--observe-power-uart", action="store_true")
    p.add_argument("--model-cold-boot", action="store_true")
    p.add_argument("--acknowledge-cold-boot", action="store_true")
    p.add_argument("--model-accessory-power", action="store_true")
    p.add_argument("--model-uart-rtc", action="store_true")
    p.add_argument("--model-panel", action="store_true")
    p.add_argument("--trace-power-reads", action="store_true")
    p.add_argument("--single-thread-tcg", action="store_true")
    p.add_argument("--use-pit-clock", action="store_true")
    p.add_argument("--quiet-vmvga", action="store_true")
    p.add_argument("--ram-qnx-inputs", action="store_true")
    p.add_argument("--stock-update-usb", action="store_true")
    p.add_argument("--hv-storage", action="store_true")
    p.add_argument("--hv-backup", action="store_true")
    p.add_argument("--update-gdb", action="store_true")
    p.add_argument("--restart-digest")
    p.add_argument("--hv-boot-profile", choices=("normal", "mirror"))
    p.add_argument("--ram-factory-tap", action="store_true")
    p.add_argument("--emmc-slot3", action="store_true")
    p.add_argument("--start-linux-on-host-ready", action="store_true")
    p.add_argument("--emmc-mode", choices=("stock", "counts", "batch", "classified", "handshake", "irq", "madt"), default="stock")
    p.add_argument("--apl-vtd", action="store_true")
    p.add_argument("--apl-spi", action="store_true")
    p.add_argument("--unix-link", action="store_true")
    p.add_argument("--observe-linux-home", action="store_true")
    p.add_argument("--whpx-linux", action="store_true")
    p.add_argument("--observe-cid-service-gate", action="store_true")
    p.add_argument("--observe-cid-slm", action="store_true")
    p.add_argument("--trace-cid-gpio-value", action="store_true")
    p.add_argument("--observe-windowrouter-spawn", action="store_true")
    p.add_argument("--observe-vehicle-boot-gates", action="store_true")
    p.add_argument("--observe-slavecontroller-gate", action="store_true")
    p.add_argument("--cid-helper-sha256")
    p.add_argument("--cid-screen-conf")
    args = p.parse_args()
    if args.hv_storage and not args.stock_update_usb:
        p.error("HV storage requires the stock USB RAM fixture")
    if args.update_gdb and not args.stock_update_usb:
        p.error("HV GDB requires the isolated stock USB profile")
    if args.hv_boot_profile and not args.hv_storage:
        p.error("HV boot configuration requires HV storage")
    if args.stock_update_usb and not (args.whpx_linux and args.ram_qnx_inputs and
                                      args.passive_stock_observation and args.integrated_cid):
        p.error("stock update requires the isolated WHPX pair")
    if args.ram_factory_tap and not (args.ram_qnx_inputs and args.passive_stock_observation
                                     and args.control_dir and not args.cid_cache_qemu):
        p.error("RAM factory capture requires the isolated passive pair with RAM inputs")
    if args.start_linux_on_host_ready and not (args.passive_stock_observation and args.early_service_observer):
        p.error("Host readiness requires the paired QNX path observer")
    if args.whpx_linux:
        if not (args.observe_linux_home and args.control_dir and args.passive_stock_observation
                and not args.expose_cid_cache_viewer):
            p.error("WHPX requires an isolated passive pair with the Linux display observer")
        # Keep stdout exclusively for QEMU socket framing.
        sys.stdout = sys.stderr
    if args.observe_linux_home and not args.passive_stock_observation:
        p.error("Linux Home observation requires a passive paired run")
    if args.model_accessory_power and not args.acknowledge_cold_boot:
        p.error("accessory-power model requires the virtual boot handshake")
    if args.model_uart_rtc and not (args.model_cold_boot and args.whpx_linux):
        p.error("RTC model requires the isolated WHPX cold-start peer")
    if args.model_panel and not (args.model_accessory_power and args.whpx_linux and args.control_dir):
        p.error("panel model requires the isolated powered WHPX pair")
    if args.acknowledge_cold_boot and not args.model_cold_boot:
        p.error("a virtual boot acknowledgment requires a modeled cold start")
    if args.model_cold_boot and not (args.observe_power_uart and args.early_service_observer):
        p.error("cold boot model requires an observed power UART and early observer")
    if args.observe_power_uart and not (args.apl_uart_5aee and args.control_dir
                                        and not args.expose_cid_cache_viewer):
        p.error("power UART observation requires the isolated persistent 5aee pair")
    if args.passive_stock_observation and not (args.integrated_cid and args.apl_uart_5aee):
        p.error("passive stock observation requires integrated CID and 5aee UART")
    if args.apl_uart_5ac0 and not (args.integrated_cid and args.apl_uart_5aee):
        p.error("5ac0 UART requires integrated CID and 5aee UART")
    if args.apl_uart_5abc and not (args.control_dir and args.apl_uart_5ac0 and not args.cid_cache_qemu):
        p.error("5abc requires the persistent dual-UART pair and no CID cache")
    if args.early_service_observer and not args.passive_stock_observation:
        p.error("early service observer requires passive stock observation")
    if args.air_transmitter and not args.integrated_cid:
        p.error("AIR transmitter requires integrated CID")
    if args.cid_cache_qemu and not args.integrated_cid:
        p.error("CID cache QEMU requires integrated CID")
    if args.expose_cid_cache_viewer and not args.cid_cache_qemu:
        p.error("CID cache viewer export requires CID cache QEMU")
    if args.observe_cid_service_gate and (args.integrated_cid or not args.qnx_service_gate):
        p.error("CID service observation requires meter-only service-gated pair")
    if args.trace_cid_gpio_value and not args.observe_cid_service_gate:
        p.error("GPIO value trace requires CID service observation")
    if args.observe_windowrouter_spawn and not (args.integrated_cid and args.air_transmitter):
        p.error("WindowRouter observation requires integrated CID and stock AIR transmitter")
    if args.observe_slavecontroller_gate and not (args.integrated_cid and args.qnx_service_gate):
        p.error("SlaveController observation requires held integrated CID pair")
    if not 1024 <= args.factory_port <= 65535 or not 120 <= args.duration <= 300:
        p.error("invalid port or duration")
    if args.control_dir:
        if not args.passive_stock_observation or not args.qnx_service_gate:
            p.error("control-dir requires a held passive stock pair")
        if not 60 <= args.session_seconds <= 3600:
            p.error("session-seconds must be 60..3600")
        if not args.control_dir.is_dir() or args.control_dir.is_symlink():
            p.error("control-dir must be an existing real directory")
    for name in ("qemu", "roms", "fhi", "qnx_root", "helper", "host_ifs",
                 "card", "qnx_probe", "linux_kernel", "linux_disks", "output"):
        if not getattr(args, name).exists():
            p.error(f"missing {name}")
    for name in ("root.qcow2", "vdb.img", "vdc.img", "vdd.img", "vde.img",
                 "vdf.img", "vdg.img", "vdh.img"):
        if not (args.linux_disks / name).is_file():
            p.error(f"missing prepared Linux disk {name}")
    if args.unix_link and not (args.whpx_linux and args.start_linux_on_host_ready):
        p.error("Unix relay requires the isolated host-ready WHPX pair")
    if not args.unix_link and listening(args.factory_port):
        p.error("factory listener port is already occupied")

    if not (args.helper_revision == "unlabeled" or
            (args.helper_revision.startswith("v") and
             args.helper_revision[1:].isdigit())):
        p.error("invalid helper revision label")
    run = Path(tempfile.mkdtemp(prefix="qnx-linux-vmvga.", dir=args.output))
    (run / "run-info.json").write_text(json.dumps({
        "scenario": ("A14 three-UART stock pair" if args.apl_uart_5abc else
                     "A14 dual-UART stock pair" if args.apl_uart_5ac0 else
                     "A14 pinned-5aee stock pair" if args.apl_uart_5aee else
                     "A14 stock pair"),
        "firmware_baseline": "A14 TG1CMM160-980",
        "helper_revision": args.helper_revision,
        "helper_sha256": args.cid_helper_sha256,
        "qemu_sha256": hashlib.sha256(args.qemu.read_bytes()).hexdigest(),
        "switches": {
            "apl_uart_5aee": args.apl_uart_5aee,
            "apl_uart_5ac0": args.apl_uart_5ac0,
            "apl_uart_5abc": args.apl_uart_5abc,
            "integrated_cid": args.integrated_cid,
            "air_transmitter": args.air_transmitter,
            "observe_power_uart": args.observe_power_uart,
            "model_cold_boot": args.model_cold_boot,
            "acknowledge_cold_boot": args.acknowledge_cold_boot,
            "model_accessory_power": args.model_accessory_power,
            "model_uart_rtc": args.model_uart_rtc,
            "model_panel": args.model_panel,
            "trace_power_reads": args.trace_power_reads,
            "qnx_single_thread_tcg": args.single_thread_tcg,
            "qnx_pit_clock": args.use_pit_clock,
            "qnx_quiet_vmvga": args.quiet_vmvga,
            "qnx_ram_inputs": args.ram_qnx_inputs,
            "stock_update_usb": args.stock_update_usb,
            "hv_storage": args.hv_storage,
            "update_gdb": args.update_gdb,
            "hv_boot_profile": args.hv_boot_profile,
            "qnx_ram_factory_tap": args.ram_factory_tap,
            "emmc_mode": args.emmc_mode,
            "emmc_slot3": args.emmc_slot3,
            "start_linux_on_host_ready": args.start_linux_on_host_ready,
            "observe_linux_home": args.observe_linux_home,
            "whpx_linux": args.whpx_linux,
            "unix_link": args.unix_link,
            "apl_vtd": args.apl_vtd,
            "apl_spi": args.apl_spi,
            "passive_stock_observation": args.passive_stock_observation,
            "early_service_observer": args.early_service_observer,
        },
    }, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(f"GR86_DUALPAIR_RUN={run}", flush=True)
    qnx_cmd = [
        "python3", str(args.qnx_probe), "--qemu", str(args.qemu),
        "--roms", str(args.roms), "--fhi", str(args.fhi),
        "--qnx-root", str(args.qnx_root), "--helper", str(args.helper),
        "--host-ifs", str(args.host_ifs), "--card", str(args.card),
        "--output", str(run), "--factory-port", str(args.factory_port),
        "--duration", str(args.duration),
    ]
    if args.qnx_service_gate:
        qnx_cmd.append("--hold-after-ready")
    if args.apl_uart_5aee:
        qnx_cmd.append("--apl-uart-5aee")
    if args.apl_uart_5ac0:
        qnx_cmd.append("--apl-uart-5ac0")
    if args.apl_uart_5abc:
        qnx_cmd.append("--apl-uart-5abc")
    if args.integrated_cid:
        if not args.qnx_service_gate or not args.cid_helper_sha256 or not args.cid_screen_conf:
            p.error("integrated CID requires service gate, helper hash and Screen config")
        qnx_cmd += ["--integrated-cid", "--cid-helper-sha256", args.cid_helper_sha256,
                    "--cid-screen-conf", args.cid_screen_conf]
        if args.cid_cache_qemu:
            qnx_cmd.append("--cid-cache-qemu")
            if args.expose_cid_cache_viewer:
                qnx_cmd.append("--expose-cid-cache-viewer")
    elif args.cid_helper_sha256 or args.cid_screen_conf:
        p.error("CID helper inputs require integrated CID")
    if args.observe_cid_service_gate:
        qnx_cmd.append("--observe-cid-service-gate")
    if args.observe_cid_slm:
        if not args.observe_cid_service_gate:
            p.error("CID SLM observation requires CID service baseline")
        qnx_cmd.append("--observe-cid-slm")
    if args.trace_cid_gpio_value:
        qnx_cmd.append("--trace-cid-gpio-value")
    if args.observe_windowrouter_spawn:
        qnx_cmd.append("--observe-windowrouter-spawn")
    if args.observe_vehicle_boot_gates:
        qnx_cmd.append("--observe-vehicle-boot-gates")
    if args.observe_slavecontroller_gate:
        qnx_cmd.append("--observe-slavecontroller-gate")
    if args.passive_stock_observation:
        qnx_cmd.append("--passive-stock-observation")
    if args.control_dir:
        qnx_cmd += ["--control-dir", str(args.control_dir),
                    "--session-seconds", str(args.session_seconds)]
    if args.early_service_observer:
        qnx_cmd.append("--early-service-observer")
    if args.observe_power_uart:
        qnx_cmd.append("--observe-power-uart")
    if args.model_cold_boot:
        qnx_cmd.append("--model-cold-boot")
    if args.acknowledge_cold_boot:
        qnx_cmd.append("--acknowledge-cold-boot")
    if args.model_accessory_power:
        qnx_cmd.append("--model-accessory-power")
    if args.model_uart_rtc:
        qnx_cmd.append("--model-uart-rtc")
    if args.model_panel:
        qnx_cmd.append("--model-panel")
    if args.trace_power_reads:
        qnx_cmd.append("--trace-power-reads")
    if args.single_thread_tcg:
        qnx_cmd.append("--single-thread-tcg")
    if args.use_pit_clock:
        qnx_cmd.append("--use-pit-clock")
    if args.quiet_vmvga:
        qnx_cmd.append("--quiet-vmvga")
    if args.ram_qnx_inputs:
        qnx_cmd.append("--ram-qnx-inputs")
    if args.stock_update_usb:
        qnx_cmd.append("--stock-update-usb")
    if args.hv_storage:
        qnx_cmd.append("--hv-storage")
    if args.hv_backup:
        if not args.hv_boot_profile:
            p.error("HV backup requires a boot profile")
        qnx_cmd.append("--hv-backup")
    if args.update_gdb:
        qnx_cmd.append("--update-gdb")
    if args.hv_boot_profile:
        qnx_cmd.extend(["--hv-boot-profile", args.hv_boot_profile])
    if args.restart_digest:
        if not args.hv_boot_profile or not args.stock_update_usb or not args.whpx_linux:
            p.error("restart requires paired stock USB and the HV boot tree")
        qnx_cmd.extend(["--restart-digest", args.restart_digest])
    if args.ram_factory_tap:
        qnx_cmd.append("--ram-factory-tap")
    if args.emmc_slot3:
        qnx_cmd.append("--emmc-slot3")
    if args.emmc_mode != "stock":
        qnx_cmd += ["--emmc-mode", args.emmc_mode]
    if args.apl_vtd:
        if not args.whpx_linux or args.emmc_mode != "madt":
            raise ValueError("VT-d is supported only on the pinned MADT pair")
        qnx_cmd.append("--apl-vtd")
    if args.apl_spi:
        if not args.apl_vtd:
            raise ValueError("SPI requires the pinned VT-d pair")
        qnx_cmd.append("--apl-spi")
    cmdline = (
        f"console=ttyS0,115200 panic=1 loglevel={7 if args.observe_linux_home else 5} root=/dev/vda "
        "rootfstype=ext4 rootwait "
        "virtionet=a0:b0:c0:d0:e0:f1;eth_inter;172.16.21.3;255.255.255.0"
    )
    linux_cmd = [
        str(args.qemu), "-L", str(args.roms),
        "-machine", "pc,accel=tcg", "-cpu", "Nehalem", "-m", "1024M",
        "-smp", "2", "-nodefaults", "-no-user-config", "-no-reboot",
    ]
    for name in ("root.qcow2", "vdb.img", "vdc.img", "vdd.img", "vde.img",
                 "vdf.img", "vdg.img", "vdh.img"):
        kind = "qcow2" if name == "root.qcow2" else "raw"
        linux_cmd += ["-drive", f"file={args.linux_disks / name},format={kind},if=virtio"]
    # A file chardev can write one byte per VM exit. Keep UART I/O off
    # the Windows shared mount so kernel printk cannot hold up xHCI.
    # Copy the original bytes in order, including the final tail on stop.
    with tempfile.NamedTemporaryFile(prefix="gr86-linux-", delete=False) as logtmp:
        linux_console = Path(logtmp.name)
    linux_cmd += [
        "-device", "qemu-xhci", "-kernel", str(args.linux_kernel),
        "-append", cmdline, "-netdev",
        f"socket,id=factory,connect=127.0.0.1:{args.factory_port}",
        "-device", "virtio-net-pci,netdev=factory,mac=a0:b0:c0:d0:e0:f1,status=off",
        "-object", f"filter-dump,id=factory_capture,netdev=factory,file={run / 'linux-link.pcap'}",
        "-device", "VGA,vgamem_mb=16", "-device", "usb-tablet",
        "-display", "none", "-monitor", "none", "-serial",
        f"file:{linux_console}",
    ]
    if args.observe_linux_home:
        linux_cmd += ["-qmp", f"unix:{LinuxVgaObserver.endpoint},server=on,wait=off"]
    deadline = time.monotonic() + args.duration + (args.session_seconds if args.control_dir else 0) + 15
    qnx = linux = relay = None
    endpoint = None
    private = None
    copied = 0
    try:
        if args.unix_link:
            # Local to the private --network none container, never a shared mount.
            private = tempfile.TemporaryDirectory(prefix="gr86-link-", dir="/tmp")
            endpoint = Path(private.name) / "board.sock"
            qnx_cmd += ["--factory-unix", str(endpoint)]
        with (run / "qnx-runner.log").open("wb") as qlog, \
             (run / ("linux-bridge.log" if args.whpx_linux else "linux-qemu.log")).open("wb") as llog:
            qnx = subprocess.Popen(qnx_cmd, stdin=subprocess.DEVNULL, stdout=qlog, stderr=subprocess.STDOUT)
            while time.monotonic() < deadline:
                if qnx.poll() is not None:
                    raise RuntimeError(f"QNX probe exited before socket listener: {qnx.returncode}")
                socket_ready = endpoint.is_socket() if endpoint else listening(args.factory_port)
                if socket_ready:
                    break
                time.sleep(0.1)
            else:
                raise TimeoutError("QNX socket listener did not appear")
            if args.passive_stock_observation:
                print("GR86_DUALPAIR_QNX_FACTORY_SOCKET_LISTENING=1", flush=True)
            elif args.qnx_service_gate:
                readiness = b"GR86_QNX_BUSPROXY_INITIALIZED=1"
                while time.monotonic() < deadline:
                    if qnx.poll() is not None:
                        raise RuntimeError(f"QNX probe exited before service readiness: {qnx.returncode}")
                    if readiness in boot_sample(run / "qnx-runner.log"):
                        print("GR86_DUALPAIR_QNX_SERVICE_READY=1", flush=True)
                        break
                    time.sleep(0.25)
                else:
                    raise TimeoutError("QNX BusProxy process did not initialize")
            if args.start_linux_on_host_ready:
                await_host_devices(run, qnx, min(deadline, time.monotonic() + args.duration),
                                   recheck=bool(args.control_dir))
                print("GR86_DUALPAIR_GUEST_DEVICE_PATHS=observed", flush=True)
            if args.whpx_linux:
                relay = pipe_ethernet(args.factory_port, endpoint, deadline, qnx)
                print("GR86_DUALPAIR_WHPX_READY=1", flush=True)
            else:
                linux = subprocess.Popen(linux_cmd, stdout=llog, stderr=subprocess.STDOUT)
            vga = LinuxVgaObserver(run) if args.observe_linux_home and linux is not None else None
            linux_exit_reported = False
            while time.monotonic() < deadline:
                if qnx.poll() is not None:
                    break
                if args.whpx_linux:
                    if (run / "linux-qemu-exit.txt").exists():
                        raise RuntimeError("WHPX peer exited before QNX")
                    time.sleep(0.20)
                    continue
                if linux.poll() is not None:
                    if not args.passive_stock_observation:
                        raise RuntimeError(f"Linux QEMU exited early: {linux.returncode}")
                    if not linux_exit_reported:
                        print(f"GR86_DUALPAIR_LINUX_EARLY_EXIT={linux.returncode}", flush=True)
                        linux_exit_reported = True
                elif vga is not None:
                    vga.sample()
                if linux_console.stat().st_size > copied:
                    with linux_console.open("rb") as src, (run / "linux-serial.log").open("ab") as dst:
                        src.seek(copied)
                        dst.write(src.read(65536))
                        copied = src.tell()
                time.sleep(0.25)
            else:
                raise TimeoutError("paired run exceeded bounded deadline")
            if qnx.returncode != 0:
                raise RuntimeError(f"QNX probe exited {qnx.returncode}")
            print(f"GR86_DUALPAIR_QNX_PROBE_EXIT={qnx.returncode}", flush=True)
            if args.whpx_linux:
                # Wait only for the host to close its packet and serial files.
                until = time.monotonic() + 15
                while not (run / "linux-qemu-exit.txt").exists():
                    if time.monotonic() >= until:
                        raise TimeoutError("WHPX peer cleanup not confirmed")
                    time.sleep(0.1)
    finally:
        if relay is not None:
            relay.close()
        stop(linux)
        stop(qnx)
        if args.ram_factory_tap and qnx is not None and qnx.returncode == 74:
            print("GR86_DUALPAIR_RAM_FACTORY_TAP_FAILED=1", flush=True)
        if private is not None:
            private.cleanup()
        if linux is not None:
            with linux_console.open("rb") as src, (run / "linux-serial.log").open("ab") as dst:
                src.seek(copied)
                shutil.copyfileobj(src, dst)
        linux_console.unlink(missing_ok=True)
        (run / "qnx-runner-exit.txt").write_text(str(qnx.returncode if qnx else "not-started") + "\n")
        if not args.whpx_linux:
            (run / "linux-qemu-exit.txt").write_text(str(linux.returncode if linux else "not-started") + "\n")

    qnx_log = (run / "qnx-runner.log").read_text(errors="replace")
    qnx_runs = list(run.glob("qnx-stockpair-vmvga.*"))
    if len(qnx_runs) != 1:
        raise RuntimeError("expected exactly one nested QNX probe run")
    qnx_serial = (qnx_runs[0] / "serial.log").read_text(errors="replace")
    if not args.passive_stock_observation:
        for marker in ("GR86_NETWORK_VIRTIO_STACK_PRESENT=1",
                       "GR86_NETWORK_VP0_ADDRESS_TO_VT0=1",
                       "GR86_REAL_FIRST_METER_DRAWING",
                       "GR86_STOCK_BASEFS_IMAGE_AVAILABLE"):
            if marker not in qnx_serial:
                raise RuntimeError(f"QNX observed gate absent: {marker}")
        if "GR86_FACTORY_VT0_ADDRESS_READY=1" not in qnx_log:
            raise RuntimeError("QNX vt0 factory address absent; netsvc marker is insufficient")
    qnx_arp, qnx_tcp, qnx_proxy, qnx_air, qnx_exfm = factory_packets(qnx_runs[0] / "qnx-link.pcap")
    linux_arp, linux_tcp, linux_proxy, linux_air, linux_exfm = factory_packets(run / "linux-link.pcap")
    linux_serial = (run / "linux-serial.log").read_text(errors="replace")
    if args.passive_stock_observation:
        markers = (("nic_adapter", "GR86_NETWORK_VIRTIO_STACK_PRESENT=1"),
                   ("vp0_map", "GR86_NETWORK_VP0_ADDRESS_TO_VT0=1"),
                   ("meter_draw", "GR86_REAL_FIRST_METER_DRAWING"),
                   ("basefs", "GR86_STOCK_BASEFS_IMAGE_AVAILABLE"),
                   ("ser2", "GR86_REAL_SER2_READY=1"))
        print("GR86_DUALPAIR_PASSIVE_QNX " + " ".join(
            f"{name}={'observed' if marker in qnx_serial or marker in qnx_log else 'unknown'}"
            for name, marker in markers) + " " + " ".join((
                f"network_setup={'observed' if 'network service setup done.' in qnx_serial else 'unknown'}",
                f"qnx_apps={'observed' if 'QNX apps started!' in qnx_serial else 'unknown'}",
                f"guestos_setup={'observed' if 'Guest OS setup done!' in qnx_serial else 'unknown'}")),
            flush=True)
        wanted = {("172.16.21.2", "172.16.21.3"),
                  ("172.16.21.3", "172.16.21.2")}
        print("GR86_DUALPAIR_PASSIVE_LINK " + " ".join(
            f"{name}={int(value)}" for name, value in (
                ("arp_both", wanted.issubset(qnx_arp | linux_arp)),
                ("linux_systemd", "systemd[1]" in linux_serial),
                ("vt0_address", "GR86_FACTORY_VT0_ADDRESS_READY=1" in qnx_log),
                ("busproxy_syn", "linux_syn" in qnx_proxy | linux_proxy),
                ("busproxy_synack", "qnx_synack" in qnx_proxy | linux_proxy),
                ("busproxy_data", "payload" in qnx_proxy | linux_proxy),
                ("air_syn", "linux_syn" in qnx_air | linux_air),
                ("air_synack", "qnx_synack" in qnx_air | linux_air),
                ("air_rst", "qnx_rst" in qnx_air | linux_air),
                ("air_from_linux", "linux_payload" in qnx_air | linux_air),
                ("air_from_qnx", "qnx_payload" in qnx_air | linux_air),
                ("exfm_syn", "linux_syn" in qnx_exfm | linux_exfm),
                ("exfm_synack", "qnx_synack" in qnx_exfm | linux_exfm),
                ("exfm_from_linux", "linux_payload" in qnx_exfm | linux_exfm),
                ("exfm_from_qnx", "qnx_payload" in qnx_exfm | linux_exfm),
                ("exfm_rst", "qnx_rst" in qnx_exfm | linux_exfm))), flush=True)
        print(f"GR86_DUALPAIR_PASSIVE_TCP qnx={qnx_tcp} linux={linux_tcp}", flush=True)
        return
    if "systemd[1]" not in linux_serial:
        raise RuntimeError("stock Linux systemd PID 1 was not observed")
    wanted = {("172.16.21.2", "172.16.21.3"),
              ("172.16.21.3", "172.16.21.2")}
    if not wanted.issubset(qnx_arp | linux_arp):
        raise RuntimeError(f"bidirectional factory ARP absent: QNX={qnx_arp} Linux={linux_arp}")
    if args.qnx_service_gate:
        required_proxy = {"linux_syn", "qnx_synack", "payload"}
        observed_proxy = qnx_proxy | linux_proxy
        if not required_proxy.issubset(observed_proxy):
            raise RuntimeError(f"stock BusProxy handshake/data absent: {observed_proxy}")
        print("GR86_DUALPAIR_BUSPROXY_HANDSHAKE_DATA=1", flush=True)
    if args.air_transmitter:
        observed_air = qnx_air | linux_air
        if not {"linux_syn", "qnx_synack", "linux_payload"}.issubset(observed_air):
            raise RuntimeError(f"stock Weston transmitter 65005 handshake/data absent: {observed_air}")
        print("GR86_DUALPAIR_STOCK_AIR_65005_LINUX_TRANSPORT_DATA=1", flush=True)
    observed_exfm = qnx_exfm | linux_exfm
    print("GR86_DUALPAIR_EXFM_54534 " + " ".join(
        f"{name}={int(name in observed_exfm)}" for name in
        ("linux_syn", "qnx_synack", "qnx_rst", "linux_payload", "qnx_payload")),
        flush=True)
    if args.apl_uart_5aee:
        if "GR86_REAL_SER2_READY=1" not in qnx_log:
            raise RuntimeError("stock devc-serpci /dev/ser2 gate absent")
        print("GR86_DUALPAIR_SER2_READY=1", flush=True)
    print(f"GR86_DUALPAIR_FACTORY_ARP=1 LINUX_SYSTEMD=1 QNX_TCP={qnx_tcp} LINUX_TCP={linux_tcp}", flush=True)


if __name__ == "__main__":
    main()
