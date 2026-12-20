"""Bounded VMVGA/eMMC A14 stock-host service-order probe in isolated Docker.

It uses unchanged A14 host, root, early image and startup scripts. A copied
synthetic bank-1 card is attached with snapshot=on. The *separate* helper FAT
only replaces the Intel hardware graphics step with QNX7 VMware Screen and
injects a process-scoped EGL/Screen compatibility preload into MIDDraw.
Neither screen_initialized nor firstMeterDrawing is fabricated by this runner;
the adapter creates only screen_initialized after real Screen endpoints.
The FHI loader's three VirtIO disks claim hd0..2, so this diagnostic logs
explicit hddN -> hdaN aliases before invoking stock scripts. It is not a
literal factory boot or a claim about physical bank/partition geometry.
"""

import argparse
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import uuid


CARD_SHA256 = "3317bd62a2eedfbeb7923553272713f8215086cfbbf70a9d63b9a026c67937ce"
HELPER_SHA256 = "c1cf96ff32314069fda4e5b5d20de5ed200fa02813d5c9d6912bf4a8f41c83f4"
CID_SLM_HELPER_SHA256 = "5902954966f460c0445f2be0e06ba268062081fa094d3b142dfa881fd56757e3"
UART_QEMU_SHA256 = "eaae12d247a13687fb075055d3ff7aecdd8ff929510ee13332c6c6ff355c5079"
COMBINED_UART_CID_QEMU_SHA256 = "89ed1fe95b8bad7e6509203ae88b12fdf554f61f63afadb78cf239763486bb3b"
DUAL_UART_CID_QEMU_SHA256 = "5487ce3b5fe031192801121d2401610c8df7881944fbab016e7cbd261c7de8fd"
POWER_OBSERVER_SHA256 = "adffa32b77fef6b2de39405c34135b8d623e67a8d920c9cbb7968d7d866c8d8c"
THREE_UART_POWER_SHA256 = "5c92f9878006bfb84d1a6934e6ca66b8b3aa847e6ad82630c5962a12b2eb5239"
EMMC_COUNT_SHA256 = "b441c4eed311a9b8b1f9ed77c89949c0203388579e162beb12c7ef99e7bca094"
EMMC_BATCH_SHA256 = "1c33b53afb82ec4a930ab221ab7019b431fe488453d6f1c48c2c45ecb0a0af81"
EMMC_CLASSIFIED_SHA256 = "fa914d899aed739f0ac27e08b3c7b14b64be154b7129fa5f80f7412216a50516"
EMMC_HANDSHAKE_SHA256 = "f5e8a22257529674b128c421fba11bdeefd8e166dd268b4213ec7c1aa8481d25"
EMMC_IRQ_SHA256 = "97c73fbf58956b89ed4a253623a372b30b6c9a57bad017a51583fd1e2a6c04c1"
EMMC_MADT_SHA256 = "997db9dd74457a503b6e3194d8e6c0dd49f3a70f90a57a4401294651ea318ba3"
PC_VTD_SHA256 = "e6511a7092a5347c43d00c50de066d69641cb2e800149e92fd0c8e4307b25ae5"
PC_VTD_SPI_SHA256 = os.environ.get("GR86_QNX_BUILD_SHA256", "868f1d4b47f04edcd460ab354d6e69da9d41ba5a8930e32de8b6030a8eecd450")
THREE_UART_CID_QEMU_SHA256 = "c72ee7dbb471f5f237a77c82aaed8e313fc61d3130f021b0dc0d079fd1942984"
CID_QEMU_SHA256 = "bd5fc2041524006c88975cf2bcfe32b3aae802aab770370fa637c6409613eb56"
CID_CACHE_QEMU_SHA256 = "9f1ad0d08a17111e0cfecc1bafff357e3557c5fdfce75a41493c882e59dc1c55"
PASSIVE_GPIO_QEMU_SHA256 = "0afa0f47c932810342d194086de2411a0cbbf4561df33cfeadeaad4f035446b8"
PROMPT = re.compile(rb"(?:^|\r?\n)# $")


class FactoryTapError(RuntimeError):
    """Host capture setup or drain failed independently of the guest."""


class RamFactoryTap:
    """Keep only the existing QNX filter on a bounded, container-private mount."""

    root = Path("/run/gr86-factory-tap")
    limit = 64 * 1024 * 1024
    write_error = b"network dump write error - stopping dump"

    def __init__(self, run, mounts):
        options = [row[3].split(",") for row in mounts
                   if len(row) >= 4 and row[1:3] == [str(self.root), "tmpfs"]]
        if (len(options) != 1 or not {"rw", "nosuid", "nodev", "noexec"}.issubset(options[0])
                or self.root.resolve(strict=True) != self.root
                or self.root.stat().st_mode & 0o777 != 0o700
                or shutil.disk_usage(self.root).total != self.limit):
            raise RuntimeError("expected a private 64 MiB factory capture tmpfs")
        self.path = self.root / "qnx-link.pcap"
        self.target = run / self.path.name
        if os.path.lexists(self.path) or os.path.lexists(self.target):
            raise FileExistsError("factory capture path already occupied")
        self.failed = False
        self.tail = b""

    def stderr(self, chunk):
        # A failed writev can end exactly between complete capture records.
        data = self.tail + chunk
        self.failed |= self.write_error in data
        self.tail = data[1 - len(self.write_error):]

    @staticmethod
    def check_records(src, size):
        """Validate the QEMU classic Ethernet container, skipping all frame data."""
        head = src.read(24)
        if len(head) != 24 or head[:4] != b"\xd4\xc3\xb2\xa1":
            raise RuntimeError("invalid QNX factory capture header")
        major, minor, _, _, snap, link = struct.unpack("<HHIIII", head[4:])
        if (major, minor, link) != (2, 4, 1) or not snap:
            raise RuntimeError("unexpected QNX factory capture format")
        while src.tell() < size:
            record = src.read(16)
            if len(record) != 16:
                raise RuntimeError("incomplete QNX factory capture record")
            _, usec, captured, wire = struct.unpack("<IIII", record)
            if (usec >= 1_000_000 or captured != min(wire, snap)
                    or src.tell() + captured > size):
                raise RuntimeError("invalid QNX factory capture record")
            src.seek(captured, 1)

    def __enter__(self):
        print("GR86_QNX_RAM_FACTORY_TAP=1", flush=True)
        return self

    def __exit__(self, exc_type, exc, tb):
        # The passive RPC session returns from inside a try/finally. Only
        # drain after QEMU has stopped and every shutdown step has succeeded.
        if exc_type is not None:
            return
        try:
            self._publish()
        except (OSError, RuntimeError) as error:
            raise FactoryTapError("drain") from error

    def _publish(self):
        if self.failed:
            raise RuntimeError("QEMU reported a factory capture write failure")
        if self.path.is_symlink() or not self.path.is_file() or self.path.stat().st_nlink != 1:
            raise RuntimeError("missing or invalid QNX RAM factory capture")
        with self.path.open("rb") as src:
            size = os.fstat(src.fileno()).st_size
            if size > self.limit:
                raise RuntimeError("QNX factory capture exceeds the mount bound")
            self.check_records(src, size)
            src.seek(0)
            tmp = tempfile.NamedTemporaryFile(dir=self.target.parent, prefix=".tap-", delete=False)
            staged = Path(tmp.name)
            try:
                with tmp:
                    shutil.copyfileobj(src, tmp, length=1024 * 1024)
                if staged.stat().st_size != size or os.path.lexists(self.target):
                    raise RuntimeError("QNX factory capture could not be published")
                staged.rename(self.target)
            finally:
                staged.unlink(missing_ok=True)
        print(f"GR86_QNX_RAM_FACTORY_TAP_SAVED=1 bytes={size}", flush=True)


def serve_host_recheck(run, command, deadline):
    """Private dualpair request only. No caller-provided path or command."""
    now = time.monotonic()
    pending = []
    for request in run.glob("host-check.*"):
        match = re.fullmatch(r"host-check\.([0-9a-f]{24})\.([0-9]{1,15})", request.name)
        if (not match or request.is_symlink() or not request.is_file()
                or request.stat().st_size):
            continue
        request.unlink()
        remaining = min(deadline, int(match[2]) / 1000) - now
        if 0 < remaining <= 8:
            pending.append((match[1], remaining))
    if len(pending) != 1:
        return
    token, remaining = pending[0]
    # QNX sh supplies test and echo. Use all five tests in a single shell
    # sweep. An echoed command line contains $gr86_bits, never a result.
    line = ("gr86_bits=; for gr86_file in firstMeterDrawing netsvc_started "
            "mount_basefs_done audio_initialized ocpbridge_i2c_done; do "
            "if [ -e /dev/shmem/platform/$gr86_file ]; then gr86_bits=${gr86_bits}1; "
            "else gr86_bits=${gr86_bits}0; fi; done; "
            f"echo GR86_HOST_CHECK_{token}=$gr86_bits; unset gr86_bits gr86_file")
    try:
        output = command(line, timeout=min(4, remaining))
    except TimeoutError:
        return
    results = re.findall(rb"(?m)^GR86_HOST_CHECK_" + token.encode("ascii") +
                         rb"=([01]{5})\r*\n", output)
    if len(results) == 1 and time.monotonic() < now + remaining:
        print(f"GR86_HOST_CHECK_DONE_{token}={results[0].decode('ascii')}", flush=True)


def readonly_probe_line(kind, value):
    """Compile a metadata query from validated atoms; never accept shell text."""
    if kind == "procfs_lpdm":
        if value is not None:
            raise ValueError("procfs_lpdm takes no value")
        return "/dev/shmem/loaderfat/adapter/qnx_lpdm_proc_probe"
    if kind == "path":
        if not isinstance(value, str) or not re.fullmatch(r"/(?:[A-Za-z0-9._-]+/?)+", value):
            raise ValueError("path must contain only literal path components")
        if value not in ("/pdm", "/pfs_backup", "/pfs_sync_backup",
                          "/tmp/PRCM_SYSTEM_REBOOT_CHECKED", "/exfm/sem_shmem") and not value.startswith(
                ("/dev/", "/base/scripts/", "/pps/", "/mnt/", "/log/")):
            raise ValueError("path must be a QNX diagnostic endpoint")
        return f"ls -ld {value}"
    if kind == "port":
        if type(value) is not int or not 1 <= value <= 65535:
            raise ValueError("port must be an integer in 1..65535")
        return f"netstat -an | grep {value}"
    if kind == "process":
        # Process names are fixed board components. Never interpolate a
        # caller's command, PID, arguments or arbitrary target process.
        for component in ("ButtonPublisherForFHI", "ButtonDispatcher", "diag_service", "qnx_soft_vup"):
            if value == component:
                return f"pidin -p {component} threads"
        raise ValueError("expected an A14 panel component")
    raise ValueError("supported probes: path, procfs_lpdm, port, process")


def linux_discovery_count(path: Path, payload_length: int) -> int:
    """Read only the growing QNX PCAP; count one Linux discovery type."""
    try:
        with path.open("rb") as stream:
            header = stream.read(24)
            order = {b"\xd4\xc3\xb2\xa1": "<",
                     b"\xa1\xb2\xc3\xd4": ">"}.get(header[:4])
            if order is None:
                return 0
            count = 0
            while True:
                packet_header = stream.read(16)
                if len(packet_header) < 16:
                    break
                _, _, size, _ = struct.unpack(order + "IIII", packet_header)
                if size > 65535:
                    break
                frame = stream.read(size)
                if len(frame) < size:
                    break
                if len(frame) < 42 or frame[12:14] != b"\x08\x00":
                    continue
                ip = frame[14:]
                ihl = (ip[0] & 15) * 4
                if ip[9] != 17 or ihl < 20 or len(ip) < ihl + 8:
                    continue
                if ip[12:16] != socket.inet_aton("172.16.21.3") or \
                        ip[16:20] != socket.inet_aton("172.16.21.2"):
                    continue
                source, dest, length = struct.unpack_from("!HHH", ip, ihl)
                if (source, dest, length) == (54320, 54321, payload_length + 8):
                    count += 1
            return count
    except FileNotFoundError:
        return 0


def linux_air_syn_count(path: Path) -> int:
    """Count stock Linux TCP SYNs to QNX 65005 in the growing QNX PCAP."""
    try:
        with path.open("rb") as stream:
            header = stream.read(24)
            order = {b"\xd4\xc3\xb2\xa1": "<",
                     b"\xa1\xb2\xc3\xd4": ">"}.get(header[:4])
            if order is None:
                return 0
            count = 0
            while True:
                packet_header = stream.read(16)
                if len(packet_header) < 16:
                    break
                _, _, size, _ = struct.unpack(order + "IIII", packet_header)
                if size > 65535:
                    break
                frame = stream.read(size)
                if len(frame) < size:
                    break
                if len(frame) < 54 or frame[12:14] != b"\x08\x00":
                    continue
                ip = frame[14:]
                ihl = (ip[0] & 15) * 4
                if ip[9] != 6 or ihl < 20 or len(ip) < ihl + 20:
                    continue
                if ip[12:16] != socket.inet_aton("172.16.21.3") or \
                        ip[16:20] != socket.inet_aton("172.16.21.2"):
                    continue
                _, dest = struct.unpack_from("!HH", ip, ihl)
                flags = ip[ihl + 13]
                if dest == 65005 and flags & 0x02 and not flags & 0x10:
                    count += 1
            return count
    except FileNotFoundError:
        return 0


def linux_busproxy_data_count(path: Path) -> int:
    """Count Linux TCP data to QNX 65432, without reading its payload."""
    try:
        with path.open("rb") as stream:
            header = stream.read(24)
            order = {b"\xd4\xc3\xb2\xa1": "<",
                     b"\xa1\xb2\xc3\xd4": ">"}.get(header[:4])
            if order is None:
                return 0
            count = 0
            while True:
                packet_header = stream.read(16)
                if len(packet_header) < 16:
                    break
                _, _, size, _ = struct.unpack(order + "IIII", packet_header)
                if size > 65535:
                    break
                frame = stream.read(size)
                if len(frame) < size or len(frame) < 54 or \
                        frame[12:14] != b"\x08\x00":
                    continue
                ip = frame[14:]
                ihl = (ip[0] & 15) * 4
                if ip[9] != 6 or ihl < 20 or len(ip) < ihl + 20:
                    continue
                if ip[12:16] != socket.inet_aton("172.16.21.3") or \
                        ip[16:20] != socket.inet_aton("172.16.21.2"):
                    continue
                total = struct.unpack_from("!H", ip, 2)[0]
                _, dest = struct.unpack_from("!HH", ip, ihl)
                tcp_header = (ip[ihl + 12] >> 4) * 4
                if dest == 65432 and tcp_header >= 20 and \
                        total > ihl + tcp_header:
                    count += 1
            return count
    except FileNotFoundError:
        return 0


def vnc_refresh_client():
    """Attach only inside the isolated container to drive QEMU gfx_update."""
    def exact(sock, count):
        data = bytearray()
        while len(data) < count:
            chunk = sock.recv(count - len(data))
            if not chunk:
                raise RuntimeError("CID VNC closed during handshake")
            data.extend(chunk)
        return bytes(data)

    end = time.monotonic() + 5
    while True:
        try:
            sock = socket.create_connection(("127.0.0.1", 5900), timeout=2)
            break
        except OSError:
            if time.monotonic() >= end:
                raise RuntimeError("container-local CID VNC listener absent")
            time.sleep(0.1)
    try:
        sock.settimeout(5)
        version = exact(sock, 12)
        if not version.startswith(b"RFB ") or not version.endswith(b"\n"):
            raise RuntimeError("CID VNC protocol version invalid")
        sock.sendall(version)
        if version >= b"RFB 003.007\n":
            count = exact(sock, 1)[0]
            if count == 0 or count > 32 or 1 not in exact(sock, count):
                raise RuntimeError("CID VNC local no-auth mode unavailable")
            sock.sendall(b"\x01")
            if struct.unpack(">I", exact(sock, 4))[0] != 0:
                raise RuntimeError("CID VNC no-auth handshake failed")
        elif struct.unpack(">I", exact(sock, 4))[0] != 1:
            raise RuntimeError("CID VNC 3.3 no-auth mode unavailable")
        sock.sendall(b"\x01")
        name_length = struct.unpack(">I", exact(sock, 24)[20:24])[0]
        if name_length > 1024:
            raise RuntimeError("CID VNC name exceeds diagnostic bound")
        exact(sock, name_length)
        print("GR86_INTEGRATED_CID_VNC_CONNECTED=1", flush=True)
        return sock
    except Exception:
        sock.close()
        raise


def _input_version(info):
    # Readback can change atime. Reject replacement or modification of the
    # read-only copy while the remaining inputs are being prepared.
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _verify_qnx_inputs(paths, expected_helper, *, store=None):
    """Verify pins from this attempt's destination reads, or the original files."""
    digests, copies = {}, {}
    if store is not None:
        started = time.monotonic()
        for name in ("qnx-root", "helper", "host-ifs", "card"):
            target = store / name
            before = hashlib.sha256()
            after = hashlib.sha256()
            with paths[name].open("rb") as src, target.open("xb") as dst:
                for chunk in iter(lambda: src.read(4 * 1024 * 1024), b""):
                    before.update(chunk)
                    dst.write(chunk)
            target.chmod(0o400)
            with target.open("rb") as src:
                info = target.lstat()
                if not os.path.samestat(info, os.fstat(src.fileno())):
                    raise ValueError(f"RAM copy changed for {name}")
                copies[name] = _input_version(info)
                for chunk in iter(lambda: src.read(4 * 1024 * 1024), b""):
                    after.update(chunk)
            if before.digest() != after.digest():
                raise ValueError(f"RAM copy mismatch for {name}")
            digests[name] = after.hexdigest()
        print(f"GR86_RAM_INPUTS_VERIFIED=4 elapsed_ms={int(1000 * (time.monotonic() - started))}", flush=True)
        digest = digests["card"]
    else:
        card_hash = hashlib.sha256()
        with paths["card"].open("rb") as card_file:
            for chunk in iter(lambda: card_file.read(8 * 1024 * 1024), b""):
                card_hash.update(chunk)
        digest = card_hash.hexdigest()
    if digest != CARD_SHA256:
        raise ValueError("diagnostic card hash changed; refusing to run")
    helper_digest = (digests["helper"] if store is not None else
                     hashlib.sha256(paths["helper"].read_bytes()).hexdigest())
    if helper_digest != expected_helper:
        raise ValueError("stock-host VMware helper hash changed; refusing to run")
    if store is not None:
        for name, version in copies.items():
            if _input_version((store / name).lstat()) != version:
                raise ValueError(f"RAM copy changed for {name}")
        paths.update({name: store / name for name in copies})
        print(f"GR86_QNX_INPUT_CHECKS_COMPLETE=1 elapsed_ms={int(1000 * (time.monotonic() - started))}",
              flush=True)
    return helper_digest


def main():
    parser = argparse.ArgumentParser()
    for name in ("qemu", "roms", "fhi", "qnx-root", "helper", "host-ifs", "card", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--duration", type=int, default=210)
    parser.add_argument("--control-dir", type=Path)
    parser.add_argument("--session-seconds", type=int, default=900)
    parser.add_argument("--factory-port", type=int, default=18213)
    parser.add_argument("--factory-unix", type=Path)
    parser.add_argument("--hold-after-ready", action="store_true")
    parser.add_argument("--passive-stock-observation", action="store_true",
                        help="run stock scripts for the full bound without post-setup readiness assertions")
    parser.add_argument("--early-service-observer", action="store_true",
                        help="arm a detached read-only process observer before stock boot")
    parser.add_argument("--observe-power-uart", action="store_true",
                        help="isolate 5aee on a private socket pair and count UARTMID TX")
    parser.add_argument("--model-cold-boot", action="store_true",
                        help="model the first power-controller event on private 5aee only")
    parser.add_argument("--model-accessory-power", action="store_true",
                        help="simulate ACC on the private UART and wait for BootInfo to acknowledge")
    parser.add_argument("--model-uart-rtc", action="store_true",
                        help="sample host UTC once for the isolated A14 RTC input")
    parser.add_argument("--model-panel", action="store_true")
    parser.add_argument("--acknowledge-cold-boot", action="store_true",
                        help="reply only after a matching response on the private UART")
    parser.add_argument("--apl-uart-5aee", action="store_true",
                        help="opt-in private QEMU UART; require stock /dev/ser2")
    parser.add_argument("--apl-uart-5ac0", action="store_true",
                        help="opt-in second QEMU UART; observe stock /dev/ser4")
    parser.add_argument("--apl-uart-5abc", action="store_true",
                        help="opt-in meter UART; observe stock /dev/ser3")
    parser.add_argument("--integrated-cid", action="store_true")
    parser.add_argument("--trace-power-reads", action="store_true")
    parser.add_argument("--single-thread-tcg", action="store_true")
    parser.add_argument("--use-pit-clock", action="store_true")
    parser.add_argument("--quiet-vmvga", action="store_true")
    parser.add_argument("--ram-qnx-inputs", action="store_true")
    parser.add_argument("--stock-update-usb", action="store_true")
    parser.add_argument("--hv-storage", action="store_true",
                        help="separate QNX6 staging volume on the disposable stock USB RAM card")
    parser.add_argument("--hv-boot-profile", choices=("normal", "mirror"))
    parser.add_argument("--update-gdb", action="store_true")
    parser.add_argument("--restart-digest")
    parser.add_argument("--hv-backup", action="store_true")
    parser.add_argument("--ram-factory-tap", action="store_true")
    parser.add_argument("--emmc-slot3", action="store_true")
    parser.add_argument("--emmc-mode", choices=("stock", "counts", "batch", "classified", "handshake", "irq", "madt"), default="stock")
    parser.add_argument("--apl-vtd", action="store_true")
    parser.add_argument("--apl-spi", action="store_true")
    parser.add_argument("--cid-cache-qemu", action="store_true",
                        help="opt-in QEMU host CID mirror; stock guest unchanged")
    parser.add_argument("--expose-cid-cache-viewer", action="store_true",
                        help="bind VNC on container interface for localhost Docker publish")
    parser.add_argument("--observe-windowrouter-spawn", action="store_true",
                        help="one passive spawn/PPS snapshot at first stock AIR SYN")
    parser.add_argument("--observe-vehicle-boot-gates", action="store_true",
                        help="read-only QNX EXFM/CANMID/STC process and endpoint snapshot")
    parser.add_argument("--observe-slavecontroller-gate", action="store_true",
                        help="one QNX 54534/EXFM snapshot after real BusProxy data")
    parser.add_argument("--observe-cid-service-gate", action="store_true",
                        help="meter-only stock stateMonitor/GVIF and APL I2C baseline")
    parser.add_argument("--observe-cid-slm", action="store_true",
                        help="read-only native I2C SLM state query via staged SDK slmctl")
    parser.add_argument("--trace-cid-gpio-value", action="store_true",
                        help="passive exact-address rejected GPIO read/write value trace")
    parser.add_argument("--cid-helper-sha256")
    parser.add_argument("--cid-screen-conf")
    args = parser.parse_args()
    if args.ram_factory_tap and not (args.ram_qnx_inputs and args.passive_stock_observation
                                     and args.control_dir and args.integrated_cid and not args.cid_cache_qemu):
        parser.error("RAM factory capture requires the isolated passive pair with RAM inputs")
    if args.early_service_observer and not args.passive_stock_observation:
        parser.error("early service observer requires passive stock observation")
    if args.model_uart_rtc and not (args.model_cold_boot and args.early_service_observer):
        parser.error("RTC model requires the observed virtual cold-start peer")
    if args.model_panel and not (args.model_accessory_power and args.integrated_cid and args.control_dir):
        parser.error("panel model requires a private, powered QNX guest")
    if args.model_accessory_power and not args.acknowledge_cold_boot:
        parser.error("accessory power requires the private virtual boot handshake")
    if (args.trace_power_reads or args.single_thread_tcg or args.use_pit_clock) and not args.observe_power_uart:
        parser.error("these experiments require the private stock-boot UART")
    if args.trace_power_reads and (not args.apl_uart_5ac0 or args.cid_cache_qemu):
        parser.error("the observer requires an isolated two- or three-UART model")
    if args.emmc_mode != "stock" and not (args.trace_power_reads and args.apl_uart_5abc and args.ram_qnx_inputs):
        parser.error("eMMC observation requires the isolated three-UART RAM profile")
    if args.acknowledge_cold_boot and not args.model_cold_boot:
        parser.error("boot acknowledgment requires the virtual cold start")
    if args.model_cold_boot and not (args.observe_power_uart and args.early_service_observer):
        parser.error("cold boot model requires private UART and readiness observer")
    if args.observe_power_uart and not (args.control_dir and args.apl_uart_5aee
                                        and not args.expose_cid_cache_viewer):
        parser.error("power UART requires isolated persistent 5aee")
    if args.apl_uart_5ac0 and not (args.apl_uart_5aee and args.integrated_cid):
        parser.error("5ac0 UART requires integrated CID and 5aee UART")
    if args.apl_uart_5abc and not (args.apl_uart_5ac0 and args.control_dir and not args.cid_cache_qemu):
        parser.error("5abc requires the persistent dual-UART pair and no CID cache")
    if not 120 <= args.duration <= 300:
        parser.error("duration must be 120..300 seconds")
    if args.control_dir:
        if not args.passive_stock_observation or not args.hold_after_ready:
            parser.error("control-dir requires a held passive stock pair")
        if not 60 <= args.session_seconds <= 3600:
            parser.error("session-seconds must be 60..3600")
        if not args.control_dir.is_dir() or args.control_dir.is_symlink():
            parser.error("control-dir must be an existing real directory")
    if not 1024 <= args.factory_port <= 65535:
        parser.error("factory-port must be 1024..65535")
    network = f"socket,id=factory,listen=127.0.0.1:{args.factory_port}"
    if args.factory_unix is not None:
        name = args.factory_unix
        if not (args.passive_stock_observation and args.integrated_cid and
                re.fullmatch(r"/tmp/gr86-link-[a-z0-9_]{8}/board\.sock", str(name)) and
                name.parent.resolve(strict=True) == name.parent and
                name.parent.stat().st_mode & 0o777 == 0o700 and not os.path.lexists(name)):
            parser.error("expected an unused container-private Unix endpoint")
        network = f"stream,id=factory,server=on,addr.type=unix,addr.path={name}"
    if args.integrated_cid:
        if not args.hold_after_ready:
            parser.error("integrated CID requires paired service hold")
        if not args.cid_helper_sha256 or not re.fullmatch(r"[0-9a-f]{64}", args.cid_helper_sha256):
            parser.error("integrated CID requires a pinned lowercase helper SHA256")
        if not args.cid_screen_conf or not re.fullmatch(r"[A-Za-z0-9._-]+\.conf", args.cid_screen_conf):
            parser.error("integrated CID requires a Screen config basename")
    elif args.cid_helper_sha256 or args.cid_screen_conf:
        parser.error("CID helper inputs require integrated CID")
    if args.cid_cache_qemu and not args.integrated_cid:
        parser.error("CID cache QEMU requires integrated CID")
    if args.expose_cid_cache_viewer and not args.cid_cache_qemu:
        parser.error("CID cache viewer export requires CID cache QEMU")
    if args.observe_windowrouter_spawn and not args.integrated_cid:
        parser.error("WindowRouter observation requires integrated CID")
    if args.observe_slavecontroller_gate and not (args.integrated_cid and args.hold_after_ready):
        parser.error("SlaveController observation requires held integrated CID pair")
    if args.observe_cid_service_gate and (args.integrated_cid or args.apl_uart_5aee):
        parser.error("CID service baseline is meter-only and excludes other private device modes")
    if args.trace_cid_gpio_value and not args.observe_cid_service_gate:
        parser.error("GPIO value trace requires CID service baseline")
    if args.observe_cid_slm and not args.observe_cid_service_gate:
        parser.error("CID SLM observation requires CID service baseline")

    paths = {name: getattr(args, name.replace("-", "_")) for name in
             ("qemu", "roms", "fhi", "qnx-root", "helper", "host-ifs", "card", "output")}
    for name, path in paths.items():
        if not path.exists():
            parser.error(f"missing {name}: {path}")
    if paths["card"].stat().st_size != 1073741824:
        parser.error("diagnostic card must be exactly 1 GiB")
    store = None
    if args.ram_qnx_inputs:
        # The private tmpfs dies with the container. This keeps guest
        # random reads off the Windows shared folder. Verify each copied
        # input before the normal image checks, keeping all drive modes.
        store = Path("/run/gr86-qnx")
        mounts = [line.split() for line in Path("/proc/mounts").read_text().splitlines()]
        tmpfs = {fields[1] for fields in mounts if len(fields) >= 3 and fields[2] == "tmpfs"}
        if not args.passive_stock_observation or not args.control_dir or not {
                str(store), "/run/gr86-overlay"}.issubset(tmpfs):
            parser.error("the private paired tmpfs is missing")
    saving = os.environ.get("GR86_A14_SAVE_UPDATE") == "1"
    if saving:
        if not (store and args.stock_update_usb and args.hv_backup and args.hv_boot_profile
                and args.integrated_cid and not args.update_gdb and args.control_dir):
            parser.error("only the isolated expanded A14 USB profile supports save")
        import a14_update_checkpoint as checkpoint
    expected_helper = (args.cid_helper_sha256 if args.integrated_cid else
                       CID_SLM_HELPER_SHA256 if args.observe_cid_slm else HELPER_SHA256)
    try:
        helper_digest = _verify_qnx_inputs(paths, expected_helper, store=store)
        if args.hv_storage and not args.stock_update_usb:
            parser.error("hv-storage requires the isolated stock USB profile")
        if args.hv_boot_profile and not args.hv_storage:
            parser.error("hv-boot-profile requires hv-storage")
        if args.stock_update_usb:
            if store is None or not args.integrated_cid:
                parser.error("stock update requires the paired, isolated RAM profile")
            from prepare_qnx_update_card import build_card
            target = store / "update-card.img"
            update_card = build_card(paths["card"], Path("/opt/data/selector1.bin"),
                                     Path("/opt/data/selector2.bin"), target, hv_storage=args.hv_storage,
                                     hv_boot_profile=args.hv_boot_profile, restart_digest=args.restart_digest,
                                     hv_backup=args.hv_backup, save_update=saving)
            if update_card.get("backup_mib"):
                print("GR86_UPDATE_HV_BACKUP qnx6_mib=64", flush=True)
            if update_card.get("restarted"):
                print("GR86_UPDATE_HV_RESTART verified=1", flush=True)
            paths["card"] = target
            if args.hv_storage:
                print("GR86_UPDATE_HV_QNX6 staging_mib=64 profile=" +
                      (args.hv_boot_profile or "none"), flush=True)
            print("GR86_UPDATE_QNX_CARD banks=2 bank_mib=600 storage=private-tmpfs", flush=True)
    except ValueError as error:
        parser.error(str(error))
    if not os.access(paths["qemu"], os.X_OK):
        parser.error("QEMU binary is not executable")
    dsp_sha = os.environ.get("GR86_A14_DSP_SHA256")
    if dsp_sha and not (args.stock_update_usb and args.hv_backup and args.restart_digest
                        and args.integrated_cid and args.apl_spi and args.apl_vtd
                        and args.passive_stock_observation and not args.update_gdb
                        and re.fullmatch(r"[0-9a-f]{64}", dsp_sha)):
        parser.error("DSP flash model requires an isolated restarted A14 USB guest")
    if saving:
        checkpoint.begin(paths["card"], bool(dsp_sha))
    if args.apl_uart_5aee and not args.integrated_cid:
        qemu_hash = hashlib.sha256(paths["qemu"].read_bytes()).hexdigest()
        if qemu_hash != UART_QEMU_SHA256:
            parser.error("opt-in UART requires the pinned private QEMU binary")
    if args.integrated_cid or args.observe_cid_service_gate:
        qemu_hash = hashlib.sha256(paths["qemu"].read_bytes()).hexdigest()
        expected_qemu = (PC_VTD_SPI_SHA256 if args.apl_spi else
                         PC_VTD_SHA256 if args.apl_vtd else
                         EMMC_MADT_SHA256 if args.emmc_mode == "madt" else
                         EMMC_IRQ_SHA256 if args.emmc_mode == "irq" else
                         EMMC_HANDSHAKE_SHA256 if args.emmc_mode == "handshake" else
                         EMMC_CLASSIFIED_SHA256 if args.emmc_mode == "classified" else
                         EMMC_BATCH_SHA256 if args.emmc_mode == "batch" else
                         EMMC_COUNT_SHA256 if args.emmc_mode == "counts" else
                         THREE_UART_POWER_SHA256 if args.trace_power_reads and args.apl_uart_5abc else
                         POWER_OBSERVER_SHA256 if args.trace_power_reads else
                         THREE_UART_CID_QEMU_SHA256 if args.apl_uart_5abc else
                         DUAL_UART_CID_QEMU_SHA256 if args.apl_uart_5ac0 else
                         COMBINED_UART_CID_QEMU_SHA256 if args.apl_uart_5aee else
                         CID_CACHE_QEMU_SHA256 if args.cid_cache_qemu else
                         PASSIVE_GPIO_QEMU_SHA256 if args.trace_cid_gpio_value
                         else CID_QEMU_SHA256)
        if qemu_hash != (dsp_sha or expected_qemu):
            parser.error("CID service binary does not match its pinned SHA256")

    run = Path(tempfile.mkdtemp(prefix="qnx-stockpair-vmvga.", dir=paths["output"]))
    if args.stock_update_usb and args.hv_boot_profile:
        # The initially supplied profile can differ from the bank the
        # stock service committed before the last shutdown.
        live = update_card["active_config"]
        with (run.parent / "qnx-linux-config.txt").open("x", encoding="ascii") as output:
            output.write(f"{live}\n")
        print(f"GR86_UPDATE_ACTIVE_CONFIG={live}", flush=True)
    ram_tap = None
    if args.ram_factory_tap:
        try:
            ram_tap = RamFactoryTap(run, mounts)
        except (OSError, RuntimeError) as error:
            raise FactoryTapError("setup") from error
    capture = ram_tap.path if ram_tap else run / "qnx-link.pcap"
    (run / "device-map.txt").write_text(
        "FHI loader hd0=stock QNX root, hd1=read-only emulator helper, hd2=stock host IFS.\n"
        "Synthetic eMMC appears as hdd because FHI VirtIO disks claim hd0..2.\n"
        + ("Diagnostic-only hdd17 -> hda17, blank 64 MiB QNX6.\n" if args.hv_storage else "")
        + ("Diagnostic-only hdd5 -> hda5, blank 64 MiB QNX6.\n" if args.hv_backup else "")
        + ("Host VM files: " + args.hv_boot_profile + "\n" if args.hv_boot_profile else "")
        + ("Closed snapshot restored to new RAM card.\n" if args.restart_digest else "")
        + ("Diagnostic-only hdd4/6/7/8/9/10 -> hda4/6/7/8/9/10 aliases follow.\n"
           "Card is the synthetic 2 GiB A14 update fixture in RAM, SHA-256 "
           + update_card["sha256"] if args.stock_update_usb else
           "Diagnostic-only hdd4/6/8/9/10 -> hda4/6/8/9/10 aliases follow.\n"
           "Card is the existing synthetic 1 GiB A14 bank-1 fixture, SHA-256 "
           + CARD_SHA256) + (". Isolated RAM card, save only on requested stop.\n" if saving else
                              ". QEMU snapshot=on discards writes.\n") +
        "VMware Screen replaces only the Intel hardware graphics step after host IFS mount.\n"
        "Original A14 ocpbridge, metermid, detectAndRunAddSetup, guestos, qnxapp, and early scripts remain intact.\n"
        "QNX virtio NIC is an emulator-only replacement for the QVM vp0 peer; factory link remains loopback-only.\n"
        "QEMU ES1370 plus QNX7 AudioPCI/AK4531 DLLs replace only APL audio hardware at the exact stock io-audio invocation.\n"
        "An exact BusProxy vp0 to vt0 argument adapter preserves the stock binary and SLM XML.\n"
        "Original audio-setup.sh and stock io-audio manager remain unchanged; actual PCM nodes are required.\n"
        "FHI compiled startup and hypervisor VMX/qvm are not reproduced.\n"
        "Physical geometry and active root bank remain unknown.\n"
        + ("Intel 8086:5aee on a private Unix socket pair with a modeled cold-start input.\n"
           if args.model_cold_boot else
           "Intel 8086:5aee on a private Unix socket pair, TX counters only.\n"
           if args.observe_power_uart else
           "Opt-in private Intel 8086:5aee PCI UART with null serial peer; stock devc-serpci and devc-uartmid remain unchanged.\n"
           if args.apl_uart_5aee else "")
        + ("Optional 8086:5abc at synthetic 0x12 with a null TX sink and empty RX.\n"
           if args.apl_uart_5abc else "")
        + ("Opt-in second Intel 8086:5ac0 PCI UART at 0x11 with null serial peer; stock ser4 path unchanged.\n"
           if args.apl_uart_5ac0 else "")
        + ("Opt-in CID diagnostic: pinned VMVGA bus-master correction, container-local VNC refresh, "
           f"copied helper SHA256 {helper_digest}, Screen config {args.cid_screen_conf}; stock startup order unchanged.\n"
           if args.integrated_cid else "")
        + ("Opt-in QEMU host CID mirror at VNC head 1; guest Screen readback remains single-scanout.\n"
           if args.cid_cache_qemu else "")
        + ("Opt-in meter-only CID service observation: real APL I2C PCI controllers, stock "
           "stateMonitor/bspstate/GVIF path, and passive invalid-MMIO log; no readiness substitution.\n"
           if args.observe_cid_service_gate else "")
        + ("Passive exact-address GPIO rejected read/write value trace; no device/model response.\n"
           if args.trace_cid_gpio_value else "")
        + ("Read-only native I2C SLM active/dead queries through SDK slmctl staged on copied FAT.\n"
           if args.observe_cid_slm else "")
    )
    print(f"GR86_STOCKPAIR_QNX_RUN={run}", flush=True)

    argv = [
        str(paths["qemu"]), "-L", str(paths["roms"]),
        "-m", "2048", "-smp", "4", "-machine",
        "pc,vmport=on,hpet=off" if args.use_pit_clock else "pc,vmport=on",
        "-kernel", str(paths["fhi"]),
    ]
    if args.single_thread_tcg:
        argv += ["-accel", "tcg,thread=single"]
    if args.ram_qnx_inputs:
        argv += ["-trace", "enable=sdhci_error", "-trace", "enable=sdcard_set_block_count"]
    for name in ("qnx-root", "helper", "host-ifs"):
        argv += ["-drive", f"file={paths[name]},if=virtio,format=raw,readonly=on"]
    if args.quiet_vmvga and (not args.passive_stock_observation or not args.integrated_cid or args.cid_cache_qemu):
        raise ValueError("quiet VMVGA requires the paired stock display observation")
    debug = "off" if args.quiet_vmvga else "on"
    vmvga = (f"vmvga,debug={debug},gr86-bus-master-compat=on"
             if args.integrated_cid else "vmvga,debug=on")
    vnc = "vnc=127.0.0.1:0" if args.integrated_cid else "none"
    if args.cid_cache_qemu:
        vmvga = ("vmvga,id=gr86paired,debug=on,gr86-bus-master-compat=on,"
                 "gr86-dual-cache=on,gr86-cid-width=1600,"
                 "gr86-cid-height=480,gr86-meter-width=480,"
                 "gr86-meter-height=272")
        vnc_host = "0.0.0.0" if args.expose_cid_cache_viewer else "127.0.0.1"
        vnc = f"vnc={vnc_host}:0,display=gr86paired,head=1"
    argv += [
        "-drive", f"file={paths['card']},if=none,id=gr86card,format=raw" +
                  ("" if saving else ",snapshot=on"),
        # PIIX rotates the PCI interrupt with the slot. Compare SDHCI on
        # slot 3 to slot 2 without changing guest code or interrupt flags.
        "-device", "intel-apl-sdhci,id=gr86sdhci" + (",addr=0x03" if args.emmc_slot3 else ""),
        "-device", "emmc,drive=gr86card",
        "-vga", "none", "-device", vmvga,
        "-audiodev", "none,id=gr86audio",
        "-device", "es1370,audiodev=gr86audio",
        "-netdev", network,
        "-device", "virtio-net-pci,netdev=factory,mac=a0:b0:c0:d0:e0:f0",
        "-object", f"filter-dump,id=factory_capture,netdev=factory,file={capture}",
        "-serial", "stdio", "-monitor", "none", "-display", vnc, "-no-reboot",
    ]
    uart = None
    if args.observe_power_uart:
        from stock_boot_adapter.qemu_uartmid import QemuUartMid
        uart = QemuUartMid(run, args.model_cold_boot, args.acknowledge_cold_boot,
                           args.model_accessory_power, model_rtc=args.model_uart_rtc)
    if args.apl_uart_5aee:
        argv += ["-chardev", uart.backend() if uart else "null,id=gr86_uart_sink",
                 "-device", "intel-apl-uart-5aee,id=gr86_uart_5aee,"
                            "chardev=gr86_uart_sink,addr=0x0c"]
    if args.apl_uart_5ac0:
        argv += ["-chardev", "null,id=gr86_uart4_sink",
                 "-device", "intel-apl-uart-5ac0,id=gr86_uart_5ac0,"
                            "chardev=gr86_uart4_sink,addr=0x11"]
    if args.apl_uart_5abc:
        argv += ["-chardev", "null,id=gr86_uart3_sink",
                 "-device", "intel-apl-uart-5abc,id=gr86_uart_5abc,"
                            "chardev=gr86_uart3_sink,addr=0x12"]
    # The owner explicitly mounts these optional host components read-only.
    # No guest files or processes are changed by the execution observer.
    i2c = Path("/opt/stock_boot_adapter/qemu_apl_i2c.py")
    air_observer = Path("/opt/libgr86-air-path.so")
    if args.update_gdb:
        if not (args.stock_update_usb and args.apl_vtd and args.passive_stock_observation
                and store and air_observer.is_file()) or args.cid_cache_qemu:
            raise ValueError("GDB requires the isolated A14 update trace")
        # No host TCP listener. Only this container's ephemeral private RAM
        # directory is used, and the guest proceeds normally until attach.
        private = store / "hv-debug"
        private.mkdir(mode=0o700)
        (private / "session").write_text(run.parent.name, encoding="ascii")
        argv += ["-chardev", f"socket,path={private}/cpu.sock,server=on,wait=off,id=hvdbg",
                 "-gdb", "chardev:hvdbg",
                 "-qmp", f"unix:{private}/status.sock,server=on,wait=off"]
    if args.apl_spi and not args.apl_vtd:
        raise ValueError("SPI requires the pinned VT-d board")
    if args.apl_vtd:
        if not (i2c.is_file() and args.emmc_mode == "madt" and args.early_service_observer
                and args.integrated_cid):
            raise ValueError("VT-d needs the A14 MADT board with virtual controllers")
        argv += ["-device", "intel-iommu"]
        for event in ("vtd_reset_exit", "vtd_inv_qi_enable", "vtd_dmar_enable",
                      "vtd_fsts_ppf", "vtd_ir_enable"):
            argv += ["-trace", "enable=" + event]
    if i2c.is_file() or air_observer.is_file():
        if not (args.apl_uart_5abc and args.passive_stock_observation and args.integrated_cid
                and not args.observe_cid_service_gate):
            raise ValueError("board extensions outside the paired observer profile")
        if i2c.is_file():
            from stock_boot_adapter.qemu_apl_i2c import append_apl_i2c
            append_apl_i2c(argv, dsp_log=str(run.parent / "dsp-metrics.log") if dsp_sha else None)
        if args.apl_spi:
            # The stock driver enumerates the three controller functions.
            # Leave each SSI bus empty until a peripheral can be modelled.
            argv += ["-device", "intel-apl-spi-5ac2,id=apl_spi0,addr=0x19.0,multifunction=on",
                     "-device", "intel-apl-spi-5ac4,id=apl_spi1,addr=0x19.1",
                     "-device", "intel-apl-spi-5ac6,id=apl_spi2,addr=0x19.2"]
        if air_observer.is_file():
            argv += ["-plugin", f"file={air_observer},log={run / 'qnx-air-path.log'}"]
    if args.observe_cid_service_gate:
        for device, label in (("intel-apl-i2c-5ab2", "apl_i2c3"),
                              ("intel-apl-i2c-5ab4", "apl_i2c4"),
                              ("intel-apl-i2c-5ab6", "apl_i2c5"),
                              ("intel-apl-i2c-5ab8", "apl_i2c6")):
            argv += ["-device", f"{device},id={label}"]
        argv += ["-d", "invalid_mem", "-D", str(run / "invalid-mmio.log")]
    deadline = time.monotonic() + args.duration
    serial = bytearray()
    session_id = uuid.uuid4().hex

    # Buffer verbose FIFO traces in batches. Flushing every individual
    # diagnostic to a Windows shared mount can block the emulated display.
    # The live console and the controller peer remain independent.
    panel = None
    if args.model_panel:
        from stock_boot_adapter.qemu_panel import QemuPanel
        panel = QemuPanel(args.control_dir)
        panel.append(argv)
    with (ram_tap or nullcontext()), (run / "serial.log").open("wb") as serial_file, \
         (run / "qemu.log").open("wb", buffering=65536) as qemu_file:
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE,
                                    env=({**os.environ, "TMPDIR": "/run/gr86-overlay"}
                                         if args.ram_qnx_inputs else None),
                                    pass_fds=tuple(peer.child.fileno() for peer in (uart, panel) if peer))
        except BaseException:
            if panel:
                panel.finish()
            if uart:
                uart.child.close()
                uart.rx.close()
            raise
        if panel:
            panel.start()
        sel = selectors.DefaultSelector()
        if uart:
            uart.child.close()
            sel.register(uart.rx, selectors.EVENT_READ, uart)
        for stream, file in ((proc.stdout, serial_file), (proc.stderr, qemu_file)):
            os.set_blocking(stream.fileno(), False)
            sel.register(stream, selectors.EVENT_READ, file)

        def consume(key):
            chunk = os.read(key.fileobj.fileno(), 65536)
            if not chunk:
                sel.unregister(key.fileobj)
                return
            key.data.write(chunk)
            if ram_tap and key.fileobj is proc.stderr:
                ram_tap.stderr(chunk)
            if key.data is not qemu_file or args.quiet_vmvga:
                key.data.flush()
            if key.fileobj is proc.stdout:
                if uart:
                    uart.observe_console(chunk)
                serial.extend(chunk)

        def pump_until_pattern(offset, pattern, command_deadline=None):
            stop_at = min(deadline, command_deadline) if command_deadline else deadline
            while time.monotonic() < stop_at:
                if proc.poll() is not None:
                    raise RuntimeError(f"QEMU exited {proc.returncode} before shell completion")
                for key, _ in sel.select(timeout=min(0.5, max(0, stop_at - time.monotonic()))):
                    consume(key)
                if pattern.search(serial[offset:]):
                    return
            raise TimeoutError("No QNX shell completion before bounded deadline")

        def command(line, expected=None, timeout=None):
            offset = len(serial)
            token = ("GR86_CMD_DONE_" + uuid.uuid4().hex).encode("ascii")
            # QNX's /bin/sh has a working echo builtin; printf was absent in
            # prior stock-host diagnostics. The token is emitted only after
            # this command returns, even when background serial output races.
            proc.stdin.write((line + "\necho " + token.decode("ascii") + "\n").encode())
            proc.stdin.flush()
            done = re.compile(rb"(?:^|[\r\n])" + token + rb"(?:[\r\n]|$)")
            pump_until_pattern(offset, done,
                               time.monotonic() + timeout if timeout else None)
            output = bytes(serial[offset:])
            if expected and not re.search(rb"(?:^|\r?\n)" + expected + rb"\r?\n",
                                          output):
                raise RuntimeError(f"Required guest gate absent: {expected.decode()}")
            return output

        def write_control_json(name, value):
            target = args.control_dir / name
            temporary = args.control_dir / (name + ".tmp")
            temporary.write_text(json.dumps(value, ensure_ascii=True) + "\n",
                                 encoding="utf-8")
            os.replace(temporary, target)

        def serial_probe(line, timeout):
            offset = len(serial)
            token = "GR86_PROBE_DONE_" + uuid.uuid4().hex
            proc.stdin.write((line + "\ngr86_probe_rc=$?; echo " + token +
                              ":$gr86_probe_rc\n").encode("ascii"))
            proc.stdin.flush()
            done = re.compile(rb"(?:^|\r?\n)" + token.encode("ascii") +
                              rb":([0-9]+)(?:\r?\n|$)")
            pump_until_pattern(offset, done, time.monotonic() + timeout)
            output = bytes(serial[offset:])
            match = done.search(output)
            if not match:
                raise RuntimeError("serial probe completion marker missing")
            result = int(match.group(1)), output[:4096].decode("utf-8", "replace")
            serial.clear()  # The full stream is already retained in serial.log.
            return result

        requested_save = False

        def service_control_requests():
            nonlocal requested_save
            write_control_json("session.json", {"session": session_id,
                                                "state": "ready",
                                                "phase": "shell_ready"})
            print(f"GR86_SERIAL_RPC_READY={session_id}", flush=True)
            next_recheck = time.monotonic()
            check_until = min(deadline, next_recheck + args.duration)
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(f"QEMU exited during serial diagnostics: {proc.returncode}")
                requests = sorted(args.control_dir.glob("request-*.json"))
                if requests:
                    request = requests[0]
                    identifier = request.stem.removeprefix("request-")
                    response = {"session": session_id, "id": identifier, "ok": False}
                    stop = False
                    try:
                        if not re.fullmatch(r"[0-9a-f]{32}", identifier):
                            raise ValueError("invalid request identifier")
                        if request.is_symlink() or not request.is_file() or request.stat().st_size > 32768:
                            raise ValueError("request must be a regular file <= 32768 bytes")
                        payload = json.loads(request.read_text(encoding="utf-8"))
                        if payload.get("session") != session_id or payload.get("id") != identifier:
                            raise ValueError("request session or identifier mismatch")
                        if payload.get("op") == "probe":
                            kind = payload.get("kind")
                            line = readonly_probe_line(kind, payload.get("value"))
                            rc, output = serial_probe(line, 8 if kind in ("procfs_lpdm", "port") else 12)
                            response.update(ok=(rc == 0), rc=rc, output=output)
                        elif payload.get("op") == "stop":
                            response.update(ok=True, output="Stopping bounded paired session")
                            requested_save = saving
                            stop = True
                        else:
                            raise ValueError("read-only diagnostic mode supports probe and stop")
                    except Exception as error:
                        response["error"] = f"{type(error).__name__}: {error}"
                        if isinstance(error, TimeoutError):
                            response["observation"] = "unknown"
                            stop = True
                    write_control_json(f"response-{identifier}.json", response)
                    request.unlink(missing_ok=True)
                    if stop:
                        break
                    continue
                # A pending stop or interactive probe always goes first.
                now = time.monotonic()
                if args.early_service_observer and next_recheck <= now < check_until:
                    next_recheck = now + 1
                    serve_host_recheck(run, command, check_until)
                for key, _ in sel.select(timeout=min(0.25, max(0, deadline - time.monotonic()))):
                    consume(key)
                    if len(serial) > 2 * 1024 * 1024:
                        serial.clear()
            write_control_json("session.json", {"session": session_id, "state": "stopped"})

        vnc_client = None
        try:
            if args.integrated_cid:
                vnc_client = vnc_refresh_client()
            pump_until_pattern(0, PROMPT)
            command("mount -t dos -o ro,exe=all /dev/hd1 /dev/shmem/loaderfat")
            command("/dev/shmem/loaderfat/mount_ifs -T -f /dev/hd2 -m /")
            if args.integrated_cid and args.early_service_observer:
                early_pps = "/dev/shmem/loaderfat/adapter/host-pps.sh"
                command(f"if [ -f {early_pps} ]; then sh {early_pps}; fi")
            if args.apl_vtd:
                # The HV image carries this manager and its VT-d module.
                # Only use the virtual board. A transient node can be created
                # before DMAR discovery, so watch it throughout the boot.
                command("if [ ! -e /dev/smmuman ] && [ -x /sbin/smmuman ] && "
                        "[ -f /lib/dll/smmu-vtd.so ]; then "
                        "PATH=/sbin:/bin:/usr/sbin:/usr/bin:/proc/boot "
                        "LD_LIBRARY_PATH=/lib:/usr/lib:/lib/dll smmuman smmu vtd & fi")
            command("if [ -f /dev/shmem/loaderfat/adapter/graphics-setup-vmvga.sh ] && "
                    "[ -f /dev/shmem/loaderfat/adapter/gpuhighpri3 ] && "
                    "[ -f /dev/shmem/loaderfat/adapter/io-pkt-v6-hc ] && "
                    "[ -f /dev/shmem/loaderfat/adapter/ifconfig ] && "
                    "[ -f /dev/shmem/loaderfat/audio/io-audio ] && "
                    "[ -f /dev/shmem/loaderfat/audio/es1370.cfg ] && "
                    "[ -f /dev/shmem/loaderfat/audio/deva-ctrl-audiopci.so ] && "
                    "[ -f /dev/shmem/loaderfat/audio/deva-mixer-ak4531.so ] && "
                    "[ -f /dev/shmem/loaderfat/adapter/bus_proxy ] && "
                    "[ -f /dev/shmem/loaderfat/vmware/libgr86-meter-egl2-probe.so ]; "
                    "then echo GR86_EMULATOR_ADAPTER_PRESENT; fi",
                    b"GR86_EMULATOR_ADAPTER_PRESENT")
            if args.integrated_cid:
                config_name = args.cid_screen_conf
                command("if [ -r /dev/shmem/loaderfat/vmware/" + config_name + " ] && "
                        "[ -x /dev/shmem/loaderfat/vmware/qnx_screen_display_inventory ] && "
                        "grep -F '" + config_name + "' "
                        "/dev/shmem/loaderfat/adapter/graphics-setup-vmvga.sh >/dev/null; "
                        "then echo GR86_INTEGRATED_CID_CONFIG_REFERENCED=1; fi",
                        b"GR86_INTEGRATED_CID_CONFIG_REFERENCED=1")
                if args.observe_windowrouter_spawn:
                    command("if [ -f /dev/shmem/loaderfat/adapter/windowrouter ] && "
                            "[ -f /dev/shmem/loaderfat/adapter/libgr86-windowrouter-spawn-probe.so ] && "
                            "[ -x /dev/shmem/loaderfat/adapter/gr86-router-pps-state-probe ]; "
                            "then echo GR86_WINDOWROUTER_PROBE_PRESENT=1; fi",
                            b"GR86_WINDOWROUTER_PROBE_PRESENT=1")
                    command("sh -n /dev/shmem/loaderfat/adapter/windowrouter && "
                            "echo GR86_WINDOWROUTER_WRAPPER_SYNTAX_OK",
                            b"GR86_WINDOWROUTER_WRAPPER_SYNTAX_OK")
            command("sh -n /dev/shmem/loaderfat/adapter/gpuhighpri3 && "
                    "echo GR86_QNX_WRAPPER_SYNTAX_OK",
                    b"GR86_QNX_WRAPPER_SYNTAX_OK")
            command("sh -n /dev/shmem/loaderfat/adapter/io-pkt-v6-hc && "
                    "sh -n /dev/shmem/loaderfat/adapter/ifconfig && "
                    "sh -n /dev/shmem/loaderfat/audio/io-audio && "
                    "echo GR86_QNX_NETWORK_ADAPTER_SYNTAX_OK",
                    b"GR86_QNX_NETWORK_ADAPTER_SYNTAX_OK")
            if args.hold_after_ready:
                command("sh -n /dev/shmem/loaderfat/adapter/bus_proxy && "
                        "echo GR86_QNX_BUSPROXY_ADAPTER_SYNTAX_OK",
                        b"GR86_QNX_BUSPROXY_ADAPTER_SYNTAX_OK")
            command("pidin -p $$ threads", timeout=12)
            # This replaces the original compiled startup's Intel graphics
            # hardware step. The stock script is not patched or invoked.
            command("sh /dev/shmem/loaderfat/adapter/graphics-setup-vmvga.sh",
                    b"GR86_VMWARE_REAL_SCREEN_ENDPOINTS_READY")
            command("if [ -e /dev/screen/input ] && [ -e /dev/screen/requests ] && "
                    "[ -e /dev/shmem/platform/screen_initialized ]; "
                    "then echo GR86_REAL_SCREEN_READY; fi", b"GR86_REAL_SCREEN_READY")
            if args.integrated_cid:
                command("/dev/shmem/loaderfat/vmware/qnx_screen_display_inventory",
                        b"GR86_SCREEN_STOCK_DUAL_GEOMETRY=1", timeout=12)
            # These are the original compiled startup's next two hardware
            # steps. Run the stock scripts and record their real markers;
            # absent Intel OCP/UART remains an explicit device gap.
            command("on -p11r /scripts/ocpbridge-setup.sh &")
            command("/scripts/metermid-setup.sh &")
            command("/scripts/emmc-setup.sh &")
            command("waitfor /dev/hdd10 30")
            command("if [ -e /dev/hdd4 ] && [ -e /dev/hdd6 ] && "
                    "[ -e /dev/hdd8 ] && [ -e /dev/hdd9 ] && [ -e /dev/hdd10 ]; "
                    "then echo GR86_REAL_EMMC_NODES; fi", b"GR86_REAL_EMMC_NODES")
            for suffix in (4, 6, 8, 9, 10):
                command(f"ln -Ps /dev/hdd{suffix} /dev/hda{suffix}")
            if args.stock_update_usb:
                command("if [ -e /dev/hdd7 ]; then ln -Ps /dev/hdd7 /dev/hda7; fi")
                command("ls -l /dev/hdd7 /dev/hda7")
                if args.hv_storage:
                    command("if [ -e /dev/hdd17 ] && [ ! -e /dev/hda17 ]; then "
                            "ln -Ps /dev/hdd17 /dev/hda17 && "
                            "echo GR86_HV_QNX6_NODE_READY; fi", b"GR86_HV_QNX6_NODE_READY")
                    command("ls -l /dev/hdd17 /dev/hda17")
                    if args.hv_backup:
                        command("if [ -e /dev/hdd5 ] && [ ! -e /dev/hda5 ]; then "
                                "ln -Ps /dev/hdd5 /dev/hda5 && "
                                "echo GR86_HV_BACKUP_NODE_READY; fi", b"GR86_HV_BACKUP_NODE_READY")
                        command("ls -l /dev/hdd5 /dev/hda5")
            command("ls -l /dev/hda4 /dev/hda6 /dev/hda8 /dev/hda9 /dev/hda10")
            command("/scripts/mount-setup.sh")
            command("if [ -f /mnt/mount_qnxrootfs.sh ]; "
                    "then echo GR86_STOCK_BOOT_SELECTOR; fi", b"GR86_STOCK_BOOT_SELECTOR")
            if args.integrated_cid and args.early_service_observer:
                # Only the native-names image contains this preflight. The
                # private FHI backend has one NIC, no external uplink. Give
                # it the board name before either stock consumer can run.
                vp0 = "/dev/shmem/loaderfat/adapter/gr86-native-vp0.sh"
                command(f"if [ -f {vp0} ]; then sh {vp0} prepare; "
                        "else echo GR86_NATIVE_VP0=legacy; fi",
                        rb"GR86_NATIVE_VP0=(?:legacy|verified)")
            if args.early_service_observer:
                observer_path = "/dev/shmem/loaderfat/adapter/gr86-late-service-observer.sh"
                command(f"if [ -f {observer_path} ]; then sh -n {observer_path} && "
                        "echo GR86_LATE_OBSERVER_SCRIPT_READY; fi",
                        b"GR86_LATE_OBSERVER_SCRIPT_READY")
                command(f"sh {observer_path} </dev/null 2>&1 &")
                print("GR86_LATE_OBSERVER_LAUNCH_REQUESTED=1", flush=True)
            # Stock detectAndRunAddSetup starts qnxapp and guestos concurrently.
            # PATH is inherited by qnxapp -> 'on' -> stock qnx_early_setup;
            # only gpuhighpri3 basename resolution finds our adapter first.
            command("PATH=/dev/shmem/loaderfat/audio:/dev/shmem/loaderfat/adapter:/sbin:/bin:/usr/sbin:"
                    "/usr/bin:/usr/local/bin /scripts/detectAndRunAddSetup.sh")
            if args.passive_stock_observation:
                print("GR86_QNX_STOCK_SCRIPTS_LAUNCHED=1", flush=True)
                if args.control_dir:
                    deadline = time.monotonic() + args.session_seconds
                    service_control_requests()
                    return
                late_snapshot = False
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        print(f"GR86_QNX_STOCK_GUEST_EXIT={proc.returncode}", flush=True)
                        raise RuntimeError(f"QNX exited during passive stock run: {proc.returncode}")
                    for key, _ in sel.select(timeout=min(0.5, max(0, deadline - time.monotonic()))):
                        consume(key)
                    # One late read-only snapshot, after stock services have
                    # had the bounded run to advance. It never gates the run.
                    if not late_snapshot and time.monotonic() >= deadline - 20:
                        late_snapshot = True
                        try:
                            command("echo GR86_PASSIVE_SNAPSHOT_BEGIN; "
                                    "mount; "
                                    "ls -ld /dev/ser2 /dev/uart0 /dev/slm "
                                    "/dev/shmem/platform/netsvc_started "
                                    "/dev/shmem/platform/firstMeterDrawing; "
                                    "pidin -p sh ar | grep -E 'network-setup|guestos-setup|qnxapp-start'; "
                                    "pidin -p io-pkt-v6-hc ar; "
                                    "pidin -p psm threads; pidin -p PRCM threads; "
                                    "pidin -p SlaveController threads; "
                                    "netstat -an | grep -E '54534|54321|65432|65005'; "
                                    "ls -l /log/coredumps; "
                                    "echo GR86_PASSIVE_SNAPSHOT_END", timeout=10)
                            print("GR86_QNX_PASSIVE_SNAPSHOT_COMPLETE=1", flush=True)
                        except Exception as error:
                            print(f"GR86_QNX_PASSIVE_SNAPSHOT_UNAVAILABLE={type(error).__name__}",
                                  flush=True)
                print("GR86_QNX_PASSIVE_BOUNDED_RUN_DONE=1", flush=True)
                return
            command("waitfor /mnt2/early.ifs 30")
            command("if [ -e /mnt2/early.ifs ]; "
                    "then echo GR86_STOCK_QNX_ROOT; fi", b"GR86_STOCK_QNX_ROOT")
            command("waitfor /pdm 30")
            # mount-setup starts stock mounts asynchronously. Directory existence
            # is not the mount predicate: /log appeared after the first mount
            # sample in the combined-UART run. Observe the real mount table.
            mount_deadline = min(deadline, time.monotonic() + 30)
            required_mounts = (b"data", b"pdm", b"log")
            while True:
                mount_output = command("mount", timeout=min(8, max(1, mount_deadline - time.monotonic())))
                missing_mounts = tuple(directory for directory in required_mounts
                                       if not re.search(rb"/dev/hdd\d+ on /" + directory +
                                                        rb" type qnx6", mount_output))
                if not missing_mounts:
                    break
                if time.monotonic() >= mount_deadline:
                    raise RuntimeError("Stock QNX6 mounts absent after bounded mount-table wait: " +
                                       ",".join(directory.decode() for directory in missing_mounts))
            print("GR86_STOCK_QNX_DATA_MOUNTS=1", flush=True)
            command("ls -l /log/coredumps")
            command("ls -l /pps/pps_meter /dev/MeterCom /dev/ser3", timeout=8)
            command("pidin -p MeterCore threads", timeout=8)
            command("pidin -p devc-metermid threads", timeout=8)
            command("waitfor /dev/shmem/platform/gr86_vmware_mid_wrapper_invoked 30")
            command("if [ -e /dev/shmem/platform/gr86_vmware_mid_wrapper_invoked ]; "
                    "then echo GR86_EMULATOR_MIDDRAW_WRAPPER_INVOKED; fi",
                    b"GR86_EMULATOR_MIDDRAW_WRAPPER_INVOKED")
            # On the combined UART/CID boot, Screen and MIDDraw are starting
            # here. A five-second serial cat completed after its observer
            # deadline in laxom7l5, although MIDDraw was alive. Wait for the
            # genuine first-draw event before reading this diagnostic log.
            if not (args.apl_uart_5aee and args.integrated_cid):
                wrapper_log = command("cat /dev/shmem/platform/gr86_mid_wrapper.log", timeout=5)
                if b"GR86_WRAPPER_STAGE=exec_mid" not in wrapper_log:
                    raise RuntimeError("QNX wrapper did not reach direct MIDDraw exec")
                try:
                    command("slog2info | grep -Ei 'secpol|denied|spawn|loader|MIDDraw'", timeout=8)
                except TimeoutError:
                    print("GR86_EARLY_SLOG_FILTER_TIMEOUT=1", flush=True)
                wrapper_pid_match = re.search(rb"GR86_WRAPPER_PID=(\d+)", wrapper_log)
                if not wrapper_pid_match:
                    raise RuntimeError("QNX wrapper PID missing from immediate stage log")
                wrapper_pid = wrapper_pid_match.group(1).decode("ascii")
                # Targeted QNX 7 pidin avoids enumerating the full SLM process
                # tree, which stalled in the prior late failure snapshot.
                mid_process = command(f"pidin -p {wrapper_pid} threads", timeout=12)
                if b"MIDDraw" not in mid_process:
                    raise RuntimeError("Direct exec MIDDraw process absent at early targeted pidin")
            # The Screen scene query can block under the combined stock
            # service load; it is not an audio or meter-readiness gate.
            command("waitfor /dev/shmem/platform/firstMeterDrawing 60")
            command("if [ -e /dev/shmem/platform/firstMeterDrawing ]; "
                    "then echo GR86_REAL_FIRST_METER_DRAWING; fi",
                    b"GR86_REAL_FIRST_METER_DRAWING")
            wrapper_log = command("cat /dev/shmem/platform/gr86_mid_wrapper.log", timeout=12)
            if b"GR86_WRAPPER_STAGE=exec_mid" not in wrapper_log:
                raise RuntimeError("QNX wrapper did not reach direct MIDDraw exec")
            command("waitfor /dev/shmem/platform/mount_basefs_done 25")
            command("if [ -e /dev/shmem/platform/mount_basefs_done ] && "
                    "[ -e /usr/local/base/usr/bin/windowrouter ]; "
                    "then echo GR86_STOCK_BASEFS_IMAGE_AVAILABLE; fi",
                    b"GR86_STOCK_BASEFS_IMAGE_AVAILABLE")
            command("ls -l /dev/shmem/platform/netsvc_started "
                    "/dev/shmem/platform/audio_initialized "
                    "/dev/shmem/platform/ocpbridge_i2c_done")
            command("waitfor /dev/shmem/platform/netsvc_started 20")
            command("if [ -f /dev/shmem/platform/gr86_network_adapter.log ]; "
                    "then cat /dev/shmem/platform/gr86_network_adapter.log; "
                    "else echo GR86_NETWORK_ADAPTER_LOG_MISSING; fi", timeout=8)
            netsvc_state = command("if [ -e /dev/shmem/platform/netsvc_started ]; "
                    "then echo GR86_STOCK_NETSVC_MARKER=1; "
                    "else echo GR86_STOCK_NETSVC_MARKER=0; fi")
            if args.observe_slavecontroller_gate and b"GR86_STOCK_NETSVC_MARKER=0" in netsvc_state:
                # One read-only snapshot after the stock wait: distinguish a
                # running network script or second io-pkt from a script that
                # never started. Do not restart or substitute the service.
                try:
                    command("echo GR86_NETWORK_START_SNAPSHOT_BEGIN; "
                            "pidin -p io-pkt-v6-hc ar; "
                            "pidin -p sh ar | grep -E 'network-setup|guestos-setup|qnxapp-start'; "
                            "ls -l /log/coredumps; "
                            "ls -l /dev/shmem/platform/gr86_network_adapter.log; "
                            "echo GR86_NETWORK_START_SNAPSHOT_END", timeout=12)
                except TimeoutError:
                    print("GR86_NETWORK_START_SNAPSHOT_UNAVAILABLE=TimeoutError", flush=True)
            nic_status = command("ifconfig vt0", timeout=8)
            if b"inet 172.16.21.2 " not in nic_status:
                print("GR86_FACTORY_VT0_ADDRESS_READY=0", flush=True)
            else:
                print("GR86_FACTORY_VT0_ADDRESS_READY=1", flush=True)
            command("waitfor /dev/snd/pcmPreferredp 10", timeout=15)
            command("ls -l /dev/snd/pcmPreferredp /dev/snd/pcmPreferredc "
                    "/dev/i2c5 /dev/ser3 /dev/MeterCom", timeout=8)
            command("if [ -e /dev/snd/pcmPreferredp ] && "
                    "[ -e /dev/snd/pcmPreferredc ]; "
                    "then echo GR86_STOCK_AUDIO_DEVICES_READY=1; fi",
                    b"GR86_STOCK_AUDIO_DEVICES_READY=1")
            command("if [ -e /dev/i2c5 ]; "
                    "then echo GR86_STOCK_I2C5_DEVICE_READY=1; "
                    "else echo GR86_STOCK_I2C5_DEVICE_READY=0; fi")
            command("if [ -e /dev/ser3 ] && [ -e /dev/MeterCom ]; "
                    "then echo GR86_STOCK_METER_UART_READY=1; "
                    "else echo GR86_STOCK_METER_UART_READY=0; fi")
            command("if [ -e /dev/shmem/platform/audio_initialized ]; "
                    "then echo GR86_STOCK_AUDIO_MARKER=1; "
                    "else echo GR86_STOCK_AUDIO_MARKER=0; fi")
            command("if [ -f /dev/shmem/platform/gr86_audio_adapter.log ]; "
                    "then cat /dev/shmem/platform/gr86_audio_adapter.log; "
                    "else echo GR86_ES1370_ADAPTER_LOG_MISSING; fi", timeout=8)
            command("pidin -p io-audio threads", timeout=8)
            try:
                command("slog2info | grep -Ei 'io-audio|audiopci|ak4531|pcm|audio'", timeout=8)
            except TimeoutError:
                print("GR86_AUDIO_SLOG_FILTER_TIMEOUT=1", flush=True)
            command("if [ -e /dev/shmem/platform/ocpbridge_i2c_done ]; "
                    "then echo GR86_STOCK_OCP_I2C_MARKER=1; "
                    "else echo GR86_STOCK_OCP_I2C_MARKER=0; fi")
            command("pidin -p devc-metermid threads", timeout=8)
            command("pidin -p slm threads", timeout=8)
            if args.observe_cid_service_gate:
                command("waitfor /dev/i2c5 15", timeout=20)
                command("waitfor /dev/bspstate 15", timeout=20)
                command("ls -l /dev/i2c4 /dev/i2c5 /dev/bspstate", timeout=8)
                command("if [ -e /dev/bspstate ]; then echo GR86_REAL_BSPSTATE_NODE=1; "
                        "else echo GR86_REAL_BSPSTATE_NODE=0; fi", timeout=8)
                command("pidin -p stateMonitor threads", timeout=8)
                command("pidin -p gviftxInit threads", timeout=8)
                if args.observe_cid_slm:
                    command("ls -l /dev/slm_i2c /dev/shmem/loaderfat/adapter/slmctl", timeout=8)
                    for query in ("active -v", "dead -v"):
                        try:
                            command('/dev/shmem/loaderfat/adapter/slmctl -n /dev/slm_i2c '
                                    + '"' + query + '"', timeout=8)
                        except TimeoutError:
                            print("GR86_CID_SLM_QUERY_TIMEOUT=" + query.replace(" ", "_"),
                                  flush=True)
                    command("pidin -p devc-i2cmid threads", timeout=8)
                    command("pidin -p tmd threads", timeout=8)
                    command("if [ -e /dev/cidBacklight ] && [ -e /dev/cidCommSts ]; "
                            "then echo GR86_CID_REAL_NODES=1; "
                            "else echo GR86_CID_REAL_NODES=0; fi", timeout=8)
                command("ls -l /dev/slm* /dev/cidBacklight /dev/cidCommSts", timeout=8)
                try:
                    command("slog2info | grep -Ei 'stateMonitor|gviftx|gpio|slm|i2cmid'",
                            timeout=8)
                except TimeoutError:
                    print("GR86_CID_SERVICE_SLOG_FILTER_TIMEOUT=1", flush=True)
            if args.apl_uart_5aee:
                command("waitfor /dev/ser2 15", timeout=20)
                ser2 = command("ls -l /dev/ser2", timeout=8)
                if not re.search(rb"(?m)^crw[^\r\n]* /dev/ser2\r?$", ser2):
                    raise RuntimeError("stock devc-serpci did not create character /dev/ser2")
                print("GR86_REAL_SER2_READY=1", flush=True)
                if args.observe_slavecontroller_gate:
                    # This snapshot is tied to the real UART node and does
                    # not depend on BusProxy or Linux reaching the link.
                    try:
                        command("echo GR86_SLC_UART_SNAPSHOT_BEGIN; "
                                "ls -ld /dev/slm /dev/ser2 /dev/uart0 "
                                "/dev/shmem/exfm_shm_001; "
                                "pidin -p psm threads; "
                                "pidin -p PRCM threads; "
                                "pidin -p SlaveController threads; "
                                "netstat -an | grep 54534; "
                                "echo GR86_SLC_UART_SNAPSHOT_END", timeout=15)
                    except TimeoutError:
                        print("GR86_SLC_UART_SNAPSHOT_UNAVAILABLE=TimeoutError", flush=True)
                if not args.integrated_cid:
                    command("pidin -p devc-serpci threads", timeout=8)
                    command("pidin -p devc-uartmid threads", timeout=8)
                    command("ls -l /dev/uart0 /dev/uart1", timeout=8)
                    command("if [ -e /dev/uart0 ] && [ -e /dev/uart1 ]; "
                            "then echo GR86_STOCK_UARTMID_NODES=1; "
                            "else echo GR86_STOCK_UARTMID_NODES=0; fi", timeout=8)
                    try:
                        command("slog2info | grep -Ei 'serpci|uartmid|uart|serial'", timeout=8)
                    except TimeoutError:
                        print("GR86_UART_SLOG_FILTER_TIMEOUT=1", flush=True)
            if args.observe_vehicle_boot_gates:
                # One stock-service snapshot, without UART reads, shared-memory
                # payload reads, vehicle values, or synthetic readiness markers.
                print("GR86_VEHICLE_BOOT_SNAPSHOT_BEGIN=1", flush=True)
                for label, diagnostic in (
                    ("nodes", "ls -ld /dev/ser2 /dev/uart0 /dev/uart1 /dev/uart11 "
                     "/dev/can /dev/shmem/exfm_shm_001 /exfm/sem_shmem "
                     "/pdm /dev/shmem/service_manager "
                     "/dev/shmem/platform/can_started "
                     "/dev/shmem/platform/exfm_started"),
                    ("uartmid_pid", "pidin -p devc-uartmid threads"),
                    ("exfm_pid", "pidin -p exfm threads"),
                    ("canmid_pid", "pidin -p CANMID_UART threads"),
                    ("stc_pid", "pidin -p stc threads"),
                    ("pdmd_pid", "pidin -p PDMD threads"),
                    ("uart_slm", "if [ -x /dev/shmem/loaderfat/adapter/slmctl ] && "
                     "[ -e /dev/slm_uart ]; then "
                     "/dev/shmem/loaderfat/adapter/slmctl -n /dev/slm_uart "
                     "'active -v'; else echo GR86_UART_SLM_QUERY_UNAVAILABLE=1; fi"),
                ):
                    try:
                        command(diagnostic, timeout=6)
                    except TimeoutError:
                        print(f"GR86_VEHICLE_BOOT_DIAGNOSTIC_TIMEOUT={label}", flush=True)
                        break
                print("GR86_VEHICLE_BOOT_SNAPSHOT_DONE=1", flush=True)
            command("ls -l /dev/service_bus /dev/shmem/service_manager", timeout=8)
            busproxy_process = command("pidin -p bus_proxy threads", timeout=8)
            busproxy_initialized = bool(re.search(
                rb"(?m)^\s*\d+\s+\d+\s+\S*bus_proxy\b", busproxy_process))
            # Read-only firewall and discovery observations, before Linux
            # starts; marker/process presence alone does not prove packets.
            sockets = b""
            for diagnostic in (
                "pfctl -s info",
                "pfctl -sr",
                "netstat -an | grep -E '54320|54321|65432|65004'",
                "slog2info | grep -Ei 'bus_proxy|discovery|pfctl|packet filter'",
            ):
                try:
                    result = command(diagnostic, timeout=8)
                    if diagnostic.startswith("netstat"):
                        sockets = result
                except TimeoutError:
                    print(f"GR86_DISCOVERY_DIAGNOSTIC_TIMEOUT={diagnostic}", flush=True)
            busproxy_listening = bool(re.search(
                rb"172\.16\.21\.2\.65432[^\r\n]*\bLISTEN\b", sockets))
            if args.hold_after_ready:
                adapter_log = command("cat /dev/shmem/platform/gr86_network_adapter.log", timeout=8)
                if b"GR86_BUSPROXY_VP0_TO_VT0=1" not in adapter_log:
                    raise RuntimeError("stock BusProxy did not invoke emulator NIC adapter")
                if not busproxy_initialized:
                    raise RuntimeError("stock BusProxy process absent after NIC translation")
            command("ls -l /dev/screen /dev/shmem/platform/screen_initialized "
                    "/dev/shmem/platform/meterready "
                    "/dev/shmem/platform/firstMeterDrawing /dev/shmem/platform/mount_basefs_done")
            # Broad process/slog dumps have stalled earlier stock SLM runs.
            # Targeted process/device and adapter-log observations above are
            # sufficient for this first paired network gate.
            print("GR86_STOCKPAIR_QNX_OBSERVATIONS_DONE=1", flush=True)
            if busproxy_listening:
                print("GR86_QNX_BUSPROXY_65432_LISTEN=1", flush=True)
            if args.hold_after_ready:
                print("GR86_QNX_BUSPROXY_INITIALIZED=1", flush=True)
                # Keep the real provider alive while the Linux guest boots.
                # Continue draining both QEMU pipes until the bounded deadline.
                # The SlaveController diagnostic uses its own data-triggered
                # snapshot; skip the legacy first-discovery serial cat.
                request_sampled = (args.observe_windowrouter_spawn or
                                   args.observe_slavecontroller_gate)
                air_sampled = False
                slave_sampled = not args.observe_slavecontroller_gate
                next_discovery_check = 0.0
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        raise RuntimeError(f"QEMU exited after service readiness: {proc.returncode}")
                    for key, _ in sel.select(timeout=min(0.5, max(0, deadline - time.monotonic()))):
                        consume(key)
                    now = time.monotonic()
                    if args.integrated_cid and now >= next_discovery_check and \
                            (not request_sampled or
                             (args.observe_windowrouter_spawn and not air_sampled) or
                             not slave_sampled):
                        next_discovery_check = now + 1
                        if not request_sampled:
                            request101_count = linux_discovery_count(capture, 101)
                            request42_count = linux_discovery_count(capture, 42)
                            if request101_count >= 1 or request42_count >= 2:
                                request_sampled = True
                                if request101_count >= 1:
                                    print("GR86_BUSPROXY_LINUX_REQUEST101_OBSERVED=1", flush=True)
                                else:
                                    print("GR86_BUSPROXY_LINUX_DISCOVERY42_REPEATED=1", flush=True)
                                try:
                                    command("cat /dev/shmem/platform/gr86_busproxy_socket.log",
                                            timeout=12)
                                except Exception as error:
                                    print(f"GR86_BUSPROXY_SOCKET_LOG_UNAVAILABLE={type(error).__name__}",
                                          flush=True)
                        if args.observe_windowrouter_spawn and not air_sampled and \
                                linux_air_syn_count(capture) >= 1:
                            air_sampled = True
                            print("GR86_STOCK_AIR_FIRST_65005_SYN_OBSERVED=1", flush=True)
                            try:
                                command("/dev/shmem/loaderfat/adapter/gr86-router-pps-state-probe",
                                        timeout=8)
                            except Exception as error:
                                print(f"GR86_ROUTER_PPS_SNAPSHOT_UNAVAILABLE={type(error).__name__}",
                                      flush=True)
                            try:
                                command("if [ -f /dev/shmem/platform/gr86_windowrouter_spawn.log ]; "
                                        "then cat /dev/shmem/platform/gr86_windowrouter_spawn.log; "
                                        "else echo GR86_WR_TRACE_LOG_ABSENT=1; fi", timeout=8)
                            except Exception as error:
                                print(f"GR86_WINDOWROUTER_LOG_UNAVAILABLE={type(error).__name__}",
                                      flush=True)
                        if not slave_sampled and \
                                linux_busproxy_data_count(capture) >= 1:
                            slave_sampled = True
                            print("GR86_BUSPROXY_DATA_BEFORE_SLC_SNAPSHOT=1", flush=True)
                            try:
                                command(
                                    "echo GR86_SLC_SNAPSHOT_BEGIN; "
                                    "netstat -an | grep 54534; "
                                    "ls -ld /dev/ser2 /dev/uart0 "
                                    "/dev/shmem/exfm_shm_001 /exfm/sem_shmem "
                                    "/dev/slm /dev/slm_uart; "
                                    "pidin -p psm threads; "
                                    "pidin -p PRCM threads; "
                                    "pidin -p SlaveController threads; "
                                    "pidin -p exfm threads; "
                                    "if [ -x /dev/shmem/loaderfat/adapter/slmctl ] "
                                    "&& [ -e /dev/slm ]; then "
                                    "/dev/shmem/loaderfat/adapter/slmctl "
                                    "-n /dev/slm 'active -v' | grep SlaveController; "
                                    "else echo GR86_SLC_SLM_STATUS_UNAVAILABLE=1; fi; "
                                    "slog2info | grep -Ei 'EXFM_init failed|"
                                    "receive.*Boot.*PSM|set state seqNo|"
                                    "failed to SLM Start in time'; "
                                    "echo GR86_SLC_SNAPSHOT_END", timeout=12)
                            except Exception as error:
                                print(f"GR86_SLC_SNAPSHOT_UNAVAILABLE={type(error).__name__}",
                                      flush=True)
        except Exception as error:
            print(f"GR86_STOCKHOST_FIRST_FAILURE={type(error).__name__}: {error}",
                  flush=True)
            if args.passive_stock_observation:
                # A serial RPC may be desynchronized. Do not make another
                # observer call after the first setup failure or guest exit.
                raise
            # The stock early script redirects its own child output to null.
            # Our process-scoped wrapper captures MIDDraw output in guest RAM;
            # collect it before the bounded guest is torn down. Every command
            # here is observational and failure of one cannot hide the gate.
            diagnostics = [
                "cat /dev/shmem/platform/gr86_mid_wrapper.log",
                "ls -l /log/coredumps",
                "ls -l /dev/screen/input /dev/screen/requests "
                "/dev/shmem/platform/screen_initialized "
                "/dev/shmem/platform/gr86_vmware_mid_wrapper_invoked "
                "/dev/shmem/platform/firstMeterDrawing "
                "/dev/shmem/platform/mount_basefs_done",
                "mount",
            ]
            if args.integrated_cid:
                diagnostics.extend((
                    "cat /dev/shmem/platform/gr86_dual_wfd.log",
                    "slog2info | grep -Ei 'screen|wfd|gpu_drv'",
                    "pidin ar",
                ))
            for diagnostic in diagnostics:
                try:
                    command(diagnostic, timeout=10)
                except Exception as diagnostic_error:
                    print(f"GR86_DIAGNOSTIC_FAILED={diagnostic!r}: "
                          f"{diagnostic_error}", flush=True)
                    continue
            raise
        finally:
            if args.control_dir:
                try:
                    write_control_json("session.json", {"session": session_id,
                                                        "state": "stopped"})
                except OSError:
                    pass
            if vnc_client is not None:
                vnc_client.close()
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            # Capture the tail emitted by QEMU during normal shutdown, in
            # particular the final counters. Never send controller input
            # after termination or infer that a missing tail was zero.
            for stream, dest in ((proc.stdout, serial_file), (proc.stderr, qemu_file)):
                while True:
                    try:
                        tail = os.read(stream.fileno(), 65536)
                    except BlockingIOError:
                        break
                    if not tail:
                        break
                    dest.write(tail)
                    if ram_tap and stream is proc.stderr:
                        ram_tap.stderr(tail)
            sel.close()
            if panel:
                panel.finish()
            if uart:
                uart.finish()
            if saving:
                if not requested_save or proc.returncode != 0:
                    raise RuntimeError("No closed checkpoint without a requested stop and clean QEMU exit")
                checkpoint.close_card(paths["card"], update_card["reference"], run.parent, bool(dsp_sha))
            if args.observe_cid_service_gate:
                invalid_log = run / "invalid-mmio.log"
                matches = []
                values = []
                if invalid_log.exists():
                    with invalid_log.open(errors="replace") as log:
                        for line in log:
                            if "f8c7" in line.lower() and len(matches) < 20:
                                matches.append(line.rstrip())
                            if ("GR86_CID_GPIO_UNASSIGNED_" in line and
                                    len(values) < 72):
                                values.append(line.rstrip())
                print(f"GR86_CID_GPIO_INVALID_MMIO_LINES={len(matches)}", flush=True)
                for line in matches:
                    print(f"GR86_CID_GPIO_MMIO_TRACE={line}", flush=True)
                if args.trace_cid_gpio_value:
                    print(f"GR86_CID_GPIO_VALUE_TRACE_LINES={len(values)}", flush=True)
                    for line in values:
                        print(line, flush=True)


if __name__ == "__main__":
    try:
        main()
    except FactoryTapError as error:
        print(f"GR86_QNX_RAM_FACTORY_TAP_FAILED={error}", flush=True)
        raise SystemExit(74) from None  # EX_IOERR, distinct from a guest failure
