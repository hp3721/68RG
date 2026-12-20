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
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import tempfile
import time
import uuid


CARD_SHA256 = "3317bd62a2eedfbeb7923553272713f8215086cfbbf70a9d63b9a026c67937ce"
HELPER_SHA256 = "7e5fc7e603fe2343244edfcef773a9e8cc7e899ea7e26ae1fce36fd0b3a07339"
PROMPT = re.compile(rb"(?:^|\r?\n)# $")


def posix_cksum(data):
    crc = 0
    for byte in data:
        crc ^= byte << 24
        for _ in range(8):
            crc = ((crc << 1) ^ (0x04C11DB7 if crc & 0x80000000 else 0)) & 0xffffffff
    length = len(data)
    while length:
        crc ^= (length & 0xff) << 24
        for _ in range(8):
            crc = ((crc << 1) ^ (0x04C11DB7 if crc & 0x80000000 else 0)) & 0xffffffff
        length >>= 8
    return (~crc) & 0xffffffff


def base64_echo_commands(data, encoded_file):
    """Build bounded one-line QNX shell writes with a base64-only payload."""
    encoded = base64.b64encode(data).decode("ascii")
    lines = ["begin-base64 600 gr86_hot_payload"]
    lines += [encoded[i:i + 60] for i in range(0, len(encoded), 60)]
    lines.append("====")
    batches = []
    batch = []
    for index, line in enumerate(lines):
        redirect = ">" if index == 0 else ">>"
        part = f"echo '{line}' {redirect} {encoded_file}"
        if batch and len("; ".join(batch + [part])) > 1800:
            batches.append("; ".join(batch))
            batch = []
        batch.append(part)
    if batch:
        batches.append("; ".join(batch))
    return batches


def main():
    parser = argparse.ArgumentParser()
    for name in ("qemu", "roms", "fhi", "qnx-root", "helper", "host-ifs", "card", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--duration", type=int, default=210)
    parser.add_argument("--factory-port", type=int, default=18213)
    parser.add_argument("--hold-after-ready", action="store_true")
    parser.add_argument("--control-dir", type=Path)
    parser.add_argument("--session-seconds", type=int, default=900)
    args = parser.parse_args()
    if not 120 <= args.duration <= 300:
        parser.error("duration must be 120..300 seconds")
    if not 1024 <= args.factory_port <= 65535:
        parser.error("factory-port must be 1024..65535")
    if args.control_dir:
        if not args.hold_after_ready:
            parser.error("--control-dir requires --hold-after-ready")
        if not 60 <= args.session_seconds <= 3600:
            parser.error("session-seconds must be 60..3600")
        if not args.control_dir.is_dir() or args.control_dir.is_symlink():
            parser.error("control-dir must be an existing real directory")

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
    if helper_digest != HELPER_SHA256:
        parser.error("stock-host VMware helper hash changed; refusing to run")
    if not os.access(paths["qemu"], os.X_OK):
        parser.error("QEMU binary is not executable")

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
    )
    print(f"GR86_STOCKPAIR_QNX_RUN={run}", flush=True)

    argv = [
        str(paths["qemu"]), "-L", str(paths["roms"]),
        "-m", "2048", "-smp", "4", "-machine", "pc,vmport=on",
        "-kernel", str(paths["fhi"]),
    ]
    for name in ("qnx-root", "helper", "host-ifs"):
        argv += ["-drive", f"file={paths[name]},if=virtio,format=raw,readonly=on"]
    argv += [
        "-drive", f"file={paths['card']},if=none,id=gr86card,format=raw,snapshot=on",
        "-device", "intel-apl-sdhci,id=gr86sdhci",
        "-device", "emmc,drive=gr86card",
        "-vga", "none", "-device", "vmvga,debug=on",
        "-audiodev", "none,id=gr86audio",
        "-device", "es1370,audiodev=gr86audio",
        "-netdev", f"socket,id=factory,listen=127.0.0.1:{args.factory_port}",
        "-device", "virtio-net-pci,netdev=factory,mac=a0:b0:c0:d0:e0:f0",
        "-object", f"filter-dump,id=factory_capture,netdev=factory,file={run / 'qnx-link.pcap'}",
        "-serial", "stdio", "-monitor", "none", "-display", "none", "-no-reboot",
    ]
    deadline = time.monotonic() + args.duration
    serial = bytearray()
    session_id = uuid.uuid4().hex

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

        def write_control_json(name, value):
            target = args.control_dir / name
            temporary = args.control_dir / (name + ".tmp")
            temporary.write_text(json.dumps(value, ensure_ascii=True) + "\n",
                                 encoding="utf-8")
            os.replace(temporary, target)

        def serial_rpc_input(shell_input):
            if not isinstance(shell_input, str) or not 0 < len(shell_input) <= 22000 or any(
                    char in shell_input for char in ("\r", "\0")):
                raise ValueError("invalid bounded serial input")
            offset = len(serial)
            token = "GR86_RPC_DONE_" + uuid.uuid4().hex
            fence = f"echo {token}:$gr86_rpc_rc"
            proc.stdin.write((shell_input + "\ngr86_rpc_rc=$?; " +
                              "; ".join((fence, fence, fence)) + "\n").encode("utf-8"))
            proc.stdin.flush()
            done = re.compile(rb"(?:^|\r?\n)" + token.encode("ascii") +
                              rb":([0-9]+)(?:\r?\n|$)")
            pump_until_pattern(offset, done, time.monotonic() + 30)
            output = bytes(serial[offset:])
            match = done.search(output)
            if not match:
                raise RuntimeError("serial completion marker missing")
            return int(match.group(1)), output[:65536].decode("utf-8", "replace")

        def service_control_requests():
            write_control_json("session.json", {"session": session_id, "state": "ready"})
            print(f"GR86_SERIAL_RPC_READY={session_id}", flush=True)
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(f"QEMU exited during serial RPC: {proc.returncode}")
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
                        operation = payload.get("op")
                        if operation == "exec":
                            line = payload.get("command")
                            if not isinstance(line, str) or not 0 < len(line) <= 4096 or any(
                                    char in line for char in ("\n", "\r", "\0")):
                                raise ValueError("command must be one UTF-8 shell line <= 4096 characters")
                            rc, output = serial_rpc_input(line)
                            response.update(ok=(rc == 0), rc=rc, output=output)
                        elif operation == "put_text":
                            name = payload.get("name")
                            body = payload.get("text")
                            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", name):
                                raise ValueError("invalid RAM file name")
                            if not isinstance(body, str) or not body.endswith("\n") or any(
                                    char in body for char in ("\r", "\0")):
                                raise ValueError("text must be UTF-8, LF-only, and end with newline")
                            data = body.encode("utf-8")
                            if not 0 < len(data) <= 16000:
                                raise ValueError("text payload must be 1..16000 bytes")
                            temporary = f"/dev/shmem/platform/gr86_hot_{name}.tmp_{identifier}"
                            target = f"/dev/shmem/platform/gr86_hot_{name}"
                            encoded_file = temporary + ".b64"
                            # One shell line per batch. The base64 alphabet
                            # needs no shell escaping inside single quotes.
                            for batch in base64_echo_commands(data, encoded_file):
                                batch_rc, _ = serial_rpc_input(batch)
                                if batch_rc != 0:
                                    raise RuntimeError("encoded RAM batch write failed")
                            rc, output = serial_rpc_input(
                                f"/dev/shmem/loaderfat/adapter/uudecode -o {temporary} {encoded_file}; "
                                f"cksum {temporary}")
                            checksum = re.search(rb"(?m)^[ \t]*(\d+)[ \t]+(\d+)[ \t]+" +
                                                 re.escape(temporary.encode("ascii")) + rb"\r?$",
                                                 output.encode("utf-8", "replace"))
                            if rc != 0 or not checksum or (int(checksum.group(1)), int(checksum.group(2))) != (
                                    posix_cksum(data), len(data)):
                                raise RuntimeError("guest RAM transfer checksum mismatch")
                            move_rc, move_output = serial_rpc_input(f"mv {temporary} {target}")
                            if move_rc == 0:
                                serial_rpc_input(f"rm -f {encoded_file}")
                            response.update(ok=(move_rc == 0), rc=move_rc, output=move_output,
                                            path=target, cksum=int(checksum.group(1)), size=len(data))
                        elif operation == "stop":
                            response.update(ok=True, output="Stopping bounded QEMU session")
                            stop = True
                        else:
                            raise ValueError("supported operations: exec, put_text, stop")
                    except Exception as error:
                        response["error"] = f"{type(error).__name__}: {error}"
                        if isinstance(error, TimeoutError):
                            # The shell may still be inside the timed-out
                            # command. Do not queue later requests behind it.
                            stop = True
                    write_control_json(f"response-{identifier}.json", response)
                    if request.is_file():
                        request.unlink(missing_ok=True)
                    if stop:
                        break
                    continue
                for key, _ in sel.select(timeout=min(0.25, max(0, deadline - time.monotonic()))):
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        sel.unregister(key.fileobj)
                        continue
                    key.data.write(chunk)
                    key.data.flush()
                    if key.fileobj is proc.stdout:
                        serial.extend(chunk)
            write_control_json("session.json", {"session": session_id, "state": "stopped"})

        try:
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
                    "[ -f /dev/shmem/loaderfat/adapter/slmctl ] && "
                    "[ -f /dev/shmem/loaderfat/adapter/uudecode ] && "
                    "[ -f /dev/shmem/loaderfat/vmware/libgr86-meter-egl2-probe.so ]; "
                    "then echo GR86_EMULATOR_ADAPTER_PRESENT; fi",
                    b"GR86_EMULATOR_ADAPTER_PRESENT")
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
            # Stock detectAndRunAddSetup starts qnxapp and guestos concurrently.
            # PATH is inherited by qnxapp -> 'on' -> stock qnx_early_setup;
            # only gpuhighpri3 basename resolution finds our adapter first.
            command("PATH=/dev/shmem/loaderfat/audio:/dev/shmem/loaderfat/adapter:/sbin:/bin:/usr/sbin:"
                    "/usr/bin:/usr/local/bin /scripts/detectAndRunAddSetup.sh")
            command("waitfor /mnt2/early.ifs 30")
            command("if [ -e /mnt2/early.ifs ]; "
                    "then echo GR86_STOCK_QNX_ROOT; fi", b"GR86_STOCK_QNX_ROOT")
            command("waitfor /pdm 30")
            mount_output = command("mount")
            for directory in (b"data", b"pdm", b"log"):
                if not re.search(rb"/dev/hdd\d+ on /" + directory + rb" type qnx6", mount_output):
                    raise RuntimeError(f"Stock QNX6 /{directory.decode()} mount absent")
            print("GR86_STOCK_QNX_DATA_MOUNTS=1", flush=True)
            command("ls -l /log/coredumps")
            command("ls -l /pps/pps_meter /dev/MeterCom /dev/ser3", timeout=8)
            command("pidin -p MeterCore threads", timeout=8)
            command("pidin -p devc-metermid threads", timeout=8)
            command("waitfor /dev/shmem/platform/gr86_vmware_mid_wrapper_invoked 30")
            command("if [ -e /dev/shmem/platform/gr86_vmware_mid_wrapper_invoked ]; "
                    "then echo GR86_EMULATOR_MIDDRAW_WRAPPER_INVOKED; fi",
                    b"GR86_EMULATOR_MIDDRAW_WRAPPER_INVOKED")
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
            command("cat /dev/shmem/platform/gr86_mid_wrapper.log", timeout=5)
            command("if [ -e /dev/shmem/platform/firstMeterDrawing ]; "
                    "then echo GR86_REAL_FIRST_METER_DRAWING; fi",
                    b"GR86_REAL_FIRST_METER_DRAWING")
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
            command("if [ -e /dev/shmem/platform/netsvc_started ]; "
                    "then echo GR86_STOCK_NETSVC_MARKER=1; "
                    "else echo GR86_STOCK_NETSVC_MARKER=0; fi")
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
                if args.control_dir:
                    deadline = time.monotonic() + args.session_seconds
                    service_control_requests()
                    return
                # Keep the real provider alive while the Linux guest boots.
                # Continue draining both QEMU pipes until the bounded deadline.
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
        except Exception as error:
            print(f"GR86_STOCKHOST_FIRST_FAILURE={type(error).__name__}: {error}",
                  flush=True)
            # The stock early script redirects its own child output to null.
            # Our process-scoped wrapper captures MIDDraw output in guest RAM;
            # collect it before the bounded guest is torn down. Every command
            # here is observational and failure of one cannot hide the gate.
            for diagnostic in (
                "cat /dev/shmem/platform/gr86_mid_wrapper.log",
                "ls -l /log/coredumps",
                "ls -l /dev/screen/input /dev/screen/requests "
                "/dev/shmem/platform/screen_initialized "
                "/dev/shmem/platform/gr86_vmware_mid_wrapper_invoked "
                "/dev/shmem/platform/firstMeterDrawing "
                "/dev/shmem/platform/mount_basefs_done",
                "mount",
            ):
                try:
                    command(diagnostic, timeout=10)
                except Exception as diagnostic_error:
                    print(f"GR86_DIAGNOSTIC_FAILED={diagnostic!r}: "
                          f"{diagnostic_error}", flush=True)
                    break
            raise
        finally:
            if args.control_dir:
                try:
                    write_control_json("session.json", {"session": session_id, "state": "stopped"})
                except OSError:
                    pass
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            sel.close()


if __name__ == "__main__":
    main()
