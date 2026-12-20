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
import hashlib
import os
from pathlib import Path
import re
import selectors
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
CID_QEMU_SHA256 = "bd5fc2041524006c88975cf2bcfe32b3aae802aab770370fa637c6409613eb56"
CID_CACHE_QEMU_SHA256 = "9f1ad0d08a17111e0cfecc1bafff357e3557c5fdfce75a41493c882e59dc1c55"
PASSIVE_GPIO_QEMU_SHA256 = "0afa0f47c932810342d194086de2411a0cbbf4561df33cfeadeaad4f035446b8"
PROMPT = re.compile(rb"(?:^|\r?\n)# $")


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


def main():
    parser = argparse.ArgumentParser()
    for name in ("qemu", "roms", "fhi", "qnx-root", "helper", "host-ifs", "card", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--duration", type=int, default=210)
    parser.add_argument("--factory-port", type=int, default=18213)
    parser.add_argument("--hold-after-ready", action="store_true")
    parser.add_argument("--passive-stock-observation", action="store_true",
                        help="run stock scripts for the full bound without post-setup readiness assertions")
    parser.add_argument("--early-service-observer", action="store_true",
                        help="arm a detached read-only process observer before stock boot")
    parser.add_argument("--apl-uart-5aee", action="store_true",
                        help="opt-in private QEMU UART; require stock /dev/ser2")
    parser.add_argument("--apl-uart-5ac0", action="store_true",
                        help="opt-in second QEMU UART; observe stock /dev/ser4")
    parser.add_argument("--integrated-cid", action="store_true")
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
    if args.early_service_observer and not args.passive_stock_observation:
        parser.error("early service observer requires passive stock observation")
    if args.apl_uart_5ac0 and not (args.apl_uart_5aee and args.integrated_cid):
        parser.error("5ac0 UART requires integrated CID and 5aee UART")
    if not 120 <= args.duration <= 300:
        parser.error("duration must be 120..300 seconds")
    if not 1024 <= args.factory_port <= 65535:
        parser.error("factory-port must be 1024..65535")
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
    card_hash = hashlib.sha256()
    with paths["card"].open("rb") as card_file:
        for chunk in iter(lambda: card_file.read(8 * 1024 * 1024), b""):
            card_hash.update(chunk)
    digest = card_hash.hexdigest()
    if digest != CARD_SHA256:
        parser.error("diagnostic card hash changed; refusing to run")
    helper_digest = hashlib.sha256(paths["helper"].read_bytes()).hexdigest()
    expected_helper = (args.cid_helper_sha256 if args.integrated_cid else
                       CID_SLM_HELPER_SHA256 if args.observe_cid_slm else HELPER_SHA256)
    if helper_digest != expected_helper:
        parser.error("stock-host VMware helper hash changed; refusing to run")
    if not os.access(paths["qemu"], os.X_OK):
        parser.error("QEMU binary is not executable")
    if args.apl_uart_5aee and not args.integrated_cid:
        qemu_hash = hashlib.sha256(paths["qemu"].read_bytes()).hexdigest()
        if qemu_hash != UART_QEMU_SHA256:
            parser.error("opt-in UART requires the pinned private QEMU binary")
    if args.integrated_cid or args.observe_cid_service_gate:
        qemu_hash = hashlib.sha256(paths["qemu"].read_bytes()).hexdigest()
        expected_qemu = (DUAL_UART_CID_QEMU_SHA256 if args.apl_uart_5ac0 else
                         COMBINED_UART_CID_QEMU_SHA256 if args.apl_uart_5aee else
                         CID_CACHE_QEMU_SHA256 if args.cid_cache_qemu else
                         PASSIVE_GPIO_QEMU_SHA256 if args.trace_cid_gpio_value
                         else CID_QEMU_SHA256)
        if qemu_hash != expected_qemu:
            parser.error("CID service binary does not match its pinned SHA256")

    run = Path(tempfile.mkdtemp(prefix="qnx-stockpair-vmvga.", dir=paths["output"]))
    (run / "device-map.txt").write_text(
        "FHI loader hd0=stock QNX root, hd1=read-only emulator helper, hd2=stock host IFS.\n"
        "Synthetic eMMC appears as hdd because FHI VirtIO disks claim hd0..2.\n"
        "Diagnostic-only hdd4/6/8/9/10 -> hda4/6/8/9/10 aliases follow.\n"
        "Card is the existing synthetic 1 GiB A14 bank-1 fixture, SHA-256 "
        + CARD_SHA256 + ". QEMU snapshot=on discards writes.\n"
        "VMware Screen replaces only the Intel hardware graphics step after host IFS mount.\n"
        "Original A14 ocpbridge, metermid, detectAndRunAddSetup, guestos, qnxapp, and early scripts remain intact.\n"
        "QNX virtio NIC is an emulator-only replacement for the QVM vp0 peer; factory link remains loopback-only.\n"
        "QEMU ES1370 plus QNX7 AudioPCI/AK4531 DLLs replace only APL audio hardware at the exact stock io-audio invocation.\n"
        "An exact BusProxy vp0 to vt0 argument adapter preserves the stock binary and SLM XML.\n"
        "Original audio-setup.sh and stock io-audio manager remain unchanged; actual PCM nodes are required.\n"
        "FHI compiled startup and hypervisor VMX/qvm are not reproduced.\n"
        "Physical geometry and active root bank remain unknown.\n"
        + ("Opt-in private Intel 8086:5aee PCI UART with null serial peer; stock devc-serpci and devc-uartmid remain unchanged.\n"
           if args.apl_uart_5aee else "")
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
        "-m", "2048", "-smp", "4", "-machine", "pc,vmport=on",
        "-kernel", str(paths["fhi"]),
    ]
    for name in ("qnx-root", "helper", "host-ifs"):
        argv += ["-drive", f"file={paths[name]},if=virtio,format=raw,readonly=on"]
    vmvga = ("vmvga,debug=on,gr86-bus-master-compat=on"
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
        "-drive", f"file={paths['card']},if=none,id=gr86card,format=raw,snapshot=on",
        "-device", "intel-apl-sdhci,id=gr86sdhci",
        "-device", "emmc,drive=gr86card",
        "-vga", "none", "-device", vmvga,
        "-audiodev", "none,id=gr86audio",
        "-device", "es1370,audiodev=gr86audio",
        "-netdev", f"socket,id=factory,listen=127.0.0.1:{args.factory_port}",
        "-device", "virtio-net-pci,netdev=factory,mac=a0:b0:c0:d0:e0:f0",
        "-object", f"filter-dump,id=factory_capture,netdev=factory,file={run / 'qnx-link.pcap'}",
        "-serial", "stdio", "-monitor", "none", "-display", vnc, "-no-reboot",
    ]
    if args.apl_uart_5aee:
        argv += ["-chardev", "null,id=gr86_uart_sink",
                 "-device", "intel-apl-uart-5aee,id=gr86_uart_5aee,"
                            "chardev=gr86_uart_sink,addr=0x0c"]
    if args.apl_uart_5ac0:
        argv += ["-chardev", "null,id=gr86_uart4_sink",
                 "-device", "intel-apl-uart-5ac0,id=gr86_uart_5ac0,"
                            "chardev=gr86_uart4_sink,addr=0x11"]
    if args.observe_cid_service_gate:
        for device, label in (("intel-apl-i2c-5ab2", "apl_i2c3"),
                              ("intel-apl-i2c-5ab4", "apl_i2c4"),
                              ("intel-apl-i2c-5ab6", "apl_i2c5"),
                              ("intel-apl-i2c-5ab8", "apl_i2c6")):
            argv += ["-device", f"{device},id={label}"]
        argv += ["-d", "invalid_mem", "-D", str(run / "invalid-mmio.log")]
    deadline = time.monotonic() + args.duration
    serial = bytearray()

    with (run / "serial.log").open("wb") as serial_file, \
         (run / "qemu.log").open("wb") as qemu_file:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
        sel = selectors.DefaultSelector()
        for stream, file in ((proc.stdout, serial_file), (proc.stderr, qemu_file)):
            os.set_blocking(stream.fileno(), False)
            sel.register(stream, selectors.EVENT_READ, file)

        def pump_until_pattern(offset, pattern, command_deadline=None):
            stop_at = min(deadline, command_deadline) if command_deadline else deadline
            while time.monotonic() < stop_at:
                if proc.poll() is not None:
                    raise RuntimeError(f"QEMU exited {proc.returncode} before shell completion")
                for key, _ in sel.select(timeout=min(0.5, max(0, stop_at - time.monotonic()))):
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        sel.unregister(key.fileobj)
                        continue
                    key.data.write(chunk)
                    key.data.flush()
                    if key.fileobj is proc.stdout:
                        serial.extend(chunk)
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

        vnc_client = None
        try:
            if args.integrated_cid:
                vnc_client = vnc_refresh_client()
            pump_until_pattern(0, PROMPT)
            command("mount -t dos -o ro,exe=all /dev/hd1 /dev/shmem/loaderfat")
            command("/dev/shmem/loaderfat/mount_ifs -T -f /dev/hd2 -m /")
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
            command("ls -l /dev/hda4 /dev/hda6 /dev/hda8 /dev/hda9 /dev/hda10")
            command("/scripts/mount-setup.sh")
            command("if [ -f /mnt/mount_qnxrootfs.sh ]; "
                    "then echo GR86_STOCK_BOOT_SELECTOR; fi", b"GR86_STOCK_BOOT_SELECTOR")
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
                late_snapshot = False
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        print(f"GR86_QNX_STOCK_GUEST_EXIT={proc.returncode}", flush=True)
                        raise RuntimeError(f"QNX exited during passive stock run: {proc.returncode}")
                    for key, _ in sel.select(timeout=min(0.5, max(0, deadline - time.monotonic()))):
                        chunk = os.read(key.fileobj.fileno(), 65536)
                        if not chunk:
                            sel.unregister(key.fileobj)
                            continue
                        key.data.write(chunk)
                        key.data.flush()
                        if key.fileobj is proc.stdout:
                            serial.extend(chunk)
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
                        chunk = os.read(key.fileobj.fileno(), 65536)
                        if not chunk:
                            sel.unregister(key.fileobj)
                            continue
                        key.data.write(chunk)
                        key.data.flush()
                        if key.fileobj is proc.stdout:
                            serial.extend(chunk)
                    now = time.monotonic()
                    if args.integrated_cid and now >= next_discovery_check and \
                            (not request_sampled or
                             (args.observe_windowrouter_spawn and not air_sampled) or
                             not slave_sampled):
                        next_discovery_check = now + 1
                        if not request_sampled:
                            request101_count = linux_discovery_count(run / "qnx-link.pcap", 101)
                            request42_count = linux_discovery_count(run / "qnx-link.pcap", 42)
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
                                linux_air_syn_count(run / "qnx-link.pcap") >= 1:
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
                                linux_busproxy_data_count(run / "qnx-link.pcap") >= 1:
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
            if vnc_client is not None:
                vnc_client.close()
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            sel.close()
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
    main()
