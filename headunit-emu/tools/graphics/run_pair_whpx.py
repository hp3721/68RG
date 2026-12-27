"""Windows peer for the isolated paired A14 boot. Called by the paired PS1.

One QNX guest remains in its hardware-specific Linux QEMU. The Windows QEMU
uses the same A14 kernel, virtual NIC, tablet, VGA and fresh staged disks.
Only QEMU's framed Ethernet travels on the Docker stdin/stdout stream.
The optional first-request check uses a separate host-side phone helper.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
from queue import Empty, Queue
import re
import socket
import subprocess
import sys
import threading
import time
import uuid

from probe_qnx_vmvga_emmc_dualpair import LinuxVgaObserver, stop

ROOT = Path(__file__).resolve().parents[2]
TMP = ROOT / "tmp"
_MANUAL_HOSTS = ("compare", "compare-hfp", "compare-iap", "compare-capabilities")
QEMU = ROOT / "tools/qemu-win/runtime/qemu-system-x86_64.exe"
KERNEL = TMP / "gr86-kernel"
QEMU_SHA = "47d57a6072e0bb3bd98f87926eb129eb1736dfe818c67b3b81ef7ce4edd0b3cd"
KERNEL_SHA = "6ecef42f51f5d72c5d6866051a0a093543bc9aa04d2953619c7e50cbe78e61fa"


def checked(path, regex):
    path = path.absolute()
    if (path != path.resolve(strict=True) or
            not re.fullmatch(regex, path.relative_to(TMP).as_posix())):
        raise ValueError("unexpected path for isolated pair")
    return path


def _check_projection_base(base, digest):
    # The launcher has already hashed this file. Bind that verified input to
    # the projection-only root, never a passive or virtual-offer profile. An
    # Explicit emulator-only display diagnostics may extend that exact root.
    path = checked(TMP / "a14-home/iap-projection.json", r"a14-home/iap-projection\.json")
    profile = json.loads(path.read_text(encoding="utf-8-sig"))
    image = profile.get("linux") if isinstance(profile, dict) else None
    relative = base.relative_to(ROOT).as_posix()
    if not isinstance(image, dict) or not isinstance(image.get("sha256"), str):
        raise ValueError("paired projection requires the pinned projection receiver image")
    if image.get("file") == relative and image["sha256"].lower() == digest:
        return
    witness_path = TMP / "a14-home/weston-first-fault.json"
    if witness_path.is_file():
        checked(witness_path, r"a14-home/weston-first-fault\.json")
        witness = json.loads(witness_path.read_text(encoding="utf-8-sig"))
        if not isinstance(witness, dict):
            raise ValueError("invalid Weston first-fault profile")
        extended = witness.get("linux")
        if (witness.get("base_sha256") == image["sha256"]
                and isinstance(extended, dict) and extended.get("file") == relative
                and isinstance(extended.get("sha256"), str)
                and extended["sha256"].lower() == digest):
            return
    for name in ("weston-gbm-guard", "carplay-video-shim"):
        candidate = TMP / f"a14-home/{name}.json"
        if not candidate.is_file():
            continue
        checked(candidate, rf"a14-home/{name}\.json")
        profile = json.loads(candidate.read_text(encoding="utf-8-sig"))
        if not isinstance(profile, dict):
            raise ValueError(f"invalid {name} profile")
        extension = profile.get("linux")
        if (profile.get("base_sha256") == image["sha256"]
                and isinstance(extension, dict) and extension.get("file") == relative
                and isinstance(extension.get("sha256"), str)
                and extension["sha256"].lower() == digest):
            return
    raise ValueError("paired projection requires the pinned projection receiver image")


def _standby_qnx(run, disks):
    """Map A14 QVM's booted bank to the ninth WHPX block device."""
    from prepare_qnx_base_card import ROOT_SHA256
    profile = checked(run / "qnx-linux-config.txt",
                      r"qnx-linux-vmvga-runs/qnx-linux-vmvga\.[a-z0-9_]{8}/qnx-linux-config\.txt")
    if profile.stat().st_size != 2 or (selected := profile.read_bytes()) not in (b"1\n", b"5\n"):
        raise ValueError("Unsupported A14 Linux disk map")
    if selected == b"5\n":
        return []
    # Config 1 exports p8 /dev/hda7. Both emulated banks are built from
    # this identical stock image. Keep WHPX writes in its own temporary
    # COW layer. There is no shared mutable disk between QEMU instances.
    root = checked(TMP / "a14/QNX_rfs.img", r"a14/QNX_rfs\.img")
    h = hashlib.sha256()
    with root.open("rb") as src:
        while chunk := src.read(4 << 20):
            h.update(chunk)
    if root.stat().st_size != 600 << 20 or h.hexdigest() != ROOT_SHA256:
        raise ValueError("Unexpected A14 standby QNX filesystem")
    with (disks / "block-map.txt").open("a", encoding="ascii") as audit:
        audit.write("A14 profile 1: vdi=stock QNX standby p8, private snapshot\n")
    return ["-drive", f"file={root},format=raw,if=virtio,snapshot=on"]


def client_command(run, disks, base, port, display, cpus=2, clock="default", drm_cpu=None,
                   *, memory_mib=1024, usb_media=None, stock_update_usb=False,
                   projection_link=False, feed_port=None,
                   fixture=None, hydra_exe=None, uart_port=None, mic2=None, bench_compare=False,
                   receiver=None, use_hv_map=False):
    if receiver is not None and (fixture is not None or not projection_link or feed_port is None):
        raise ValueError("paired receiver needs its own monitored projection link")
    if bench_compare and (fixture is not None or display != "gtk" or uart_port is None
                          or not projection_link or hydra_exe is None):
        raise ValueError("private comparison needs the visible, isolated virtual UART")
    if mic2 is not None and (mic2 not in ("low", "high") or hydra_exe is None):
        raise ValueError("MIC2 input requires the private North GPIO build and an explicit level")
    if uart_port is not None and hydra_exe is None:
        raise ValueError("the UART peer requires the A14 SDIO model")
    if hydra_exe is not None and not projection_link:
        raise ValueError("the A14 SDIO model needs the projection controller")
    if memory_mib not in (1024, 2048, 3072):
        raise ValueError("unknown A14 virtual memory profile")
    if cpus not in (2, 3) or clock not in ("default", "tsc", "a14"):
        raise ValueError("unknown A14 CPU or clock profile")
    if fixture is not None and (display != "none" or not projection_link or feed_port is None):
        raise ValueError("controller fixture needs an observed headless projection link")
    # The A14 QVM configuration describes three Linux vCPUs sharing two
    # physical cores. The WHPX VM is independent of the QNX TCG scheduler.
    # Use the middle option for a measured, one-variable comparison. HPET
    # remains available for calibration there. No override on normal boots.
    clock_args = {"default": "", "tsc": " tsc=reliable", "a14": " nohpet tsc=reliable"}[clock]
    if drm_cpu is not None:
        if cpus != 3 or drm_cpu not in (0, 1):
            raise ValueError("invalid A14 DRM mask")
        # A14's kernel constructs its initial userspace affinity mask from
        # this early parameter. The i915 driver's default arrives too late.
        clock_args += f" drm_cpu={drm_cpu}"
    cmd = [str(QEMU), *([] if hydra_exe else ["-L", str(ROOT / "tools/qemu-win/runtime/share")]), "-machine", "pc,accel=whpx", "-cpu", "Nehalem",
           "-m", f"{memory_mib}M", "-smp", str(cpus), "-nodefaults", "-no-user-config",
           "-name", "GR86 A14 Home (QNX + Linux)", "-no-reboot",
           "-display", "gtk,show-cursor=on" if display == "gtk" else "none",
           "-monitor", "none", "-qmp", "stdio"]
    # This is a new temporary COW root. Do not open Linux's QCOW2 on
    # Windows, as it names a different, Linux-only absolute backing path.
    cmd += ["-drive", f"file={base},format=raw,if=virtio,snapshot=on"]
    for part in "bcdefgh":
        if part == "b" and stock_update_usb:
            # Two independent snapshot overlays start from the same A14
            # release. The updater still performs its own full mirror pass.
            # Never expose the prepared root or a physical disk for writes.
            if base.stat().st_size != 3500 * 1024 * 1024:
                raise ValueError("the A14 update profile requires a 3500 MiB root")
            cmd += ["-drive", f"file={base},format=raw,if=virtio,snapshot=on"]
            continue
        path = checked(disks / f"vd{part}.img",
                       rf"stock-linux-pair\.[A-Za-z0-9]{{8}}/vd{part}\.img")
        # Keep this check in sync with prepare_stock_linux_pair_disks.sh.
        expected_mib = 512 if part == "d" else 64
        if path.stat().st_size != expected_mib * 1024 * 1024 or path.stat().st_nlink != 1:
            raise ValueError("expected fresh independent paired data disks")
        cmd += ["-drive", f"file={path},format=raw,if=virtio"]
    if use_hv_map:
        if not stock_update_usb or not usb_media or display != "none":
            raise ValueError("A14 HV disk map requires the isolated USB fixture")
        cmd += _standby_qnx(run, disks)
    controller = "qemu-xhci,id=xhci" if usb_media else "qemu-xhci"
    tablet = "usb-tablet,bus=xhci.0,port=1" if usb_media else "usb-tablet"
    cmd += ["-device", controller, "-kernel", str(KERNEL), "-append",
            "console=ttyS0,115200 panic=1 loglevel=7 root=/dev/vda rootfstype=ext4 rootwait "
            "virtionet=a0:b0:c0:d0:e0:f1;eth_inter;172.16.21.3;255.255.255.0" + clock_args,
            "-netdev", f"socket,id=factory,connect=127.0.0.1:{port}",
            "-device", "virtio-net-pci,netdev=factory,mac=a0:b0:c0:d0:e0:f1,status=off",
            "-object", f"filter-dump,id=factory_capture,netdev=factory,file={run / 'linux-link.pcap'}",
            "-device", "VGA,vgamem_mb=16", "-device", tablet,
            "-serial", f"file:{run / 'linux-serial.log'}"]
    if usb_media:
        usb_args = usb_media.qemu_args(xhci_id="xhci", ports=(2, 3), writable_sink=False)
        if stock_update_usb:
            stock_image = ROOT / "tmp" / "usb-stock-tools" / "a14-official-update.qcow2"
            if (not stock_image.is_file() or stock_image.is_symlink() or
                    stock_image.stat().st_size < 3_000_000_000):
                raise ValueError("verified official A14 USB image is missing")
            marker = f"format=raw,readonly=on,file={usb_media.source}"
            replacement = f"format=qcow2,readonly=on,file={stock_image}"
            found = [i for i, arg in enumerate(usb_args) if marker in arg]
            if len(found) != 1:
                raise ValueError("source USB drive argument changed")
            usb_args[found[0]] = usb_args[found[0]].replace(marker, replacement)
        cmd += usb_args
    if projection_link:
        from a14_projection_link import isolated_args
        link_args = isolated_args(feed_port, uart_port=uart_port)
        if receiver is not None:
            receiver.attach(link_args, feed_port=feed_port, uart_port=uart_port, factory_port=port)
            cmd[cmd.index("-append")+1] += " gr86.receiver_link=1"
        if fixture is not None and fixture.media_check:
            fixture.attach_media(link_args, feed_port=feed_port, uart_port=uart_port,
                                 factory_port=port)
        if hydra_exe is not None:
            # Only the isolated radio profile has a PCI SDHCI controller.
            # Preserve the stock serial and network assignments.
            cmd[:1] = [str(hydra_exe), "-L", str(hydra_exe.parent / "share")]
            model = "gr86-lab-sdio,bus=sd-bus,hsp-primary=on,bt-class=on"
            link_args += ["-device", model + (",bt-uart=on" if uart_port else "")]
            if mic2 is not None:
                link_args += ["-device", "gr86-apl-north,mic2-det=" + ("on" if mic2 == "high" else "off")]
        if fixture is not None:
            fixture.attach(link_args)
            # Runtime only, on the restricted VM LAN created above. Neither
            # the passive profile nor a normal Home boot gets this role.
            port = fixture.clock.port
            if type(port) is not int or not 1024 <= port <= 65535:
                raise ValueError("invalid isolated controller clock")
            cmd[cmd.index("-append")+1] += f" gr86.controller_fixture=1 gr86.clock_port={port}"
        elif bench_compare:
            # Identify only this virtual peer for the optional telephone
            # observer. Never enable the headless network/controller fixture.
            cmd[cmd.index("-append")+1] += " gr86.bench_compare=1"
            if bench_compare == "compare-capabilities":
                # Identify the private reader. Only the selected root can offer.
                cmd[cmd.index("-append")+1] += " gr86.virtual_capabilities=1"
        cmd += link_args
    return cmd


def forward(conn, docker, into_linux):
    """Keep bytes in order, including partial pipe writes, without logging data."""
    try:
        while True:
            data = os.read(docker.stdout.fileno(), 65536) if into_linux else conn.recv(65536)
            if not data:
                break
            if into_linux:
                conn.sendall(data)
            else:
                view = memoryview(data)
                while view:
                    n = os.write(docker.stdin.fileno(), view)
                    if not n:
                        return
                    view = view[n:]
    except OSError:
        pass
    finally:
        try:
            conn.shutdown(socket.SHUT_WR if into_linux else socket.SHUT_RD)
        except OSError:
            pass


def update_io_totals(reply):
    """Select counters for the stock USB test. Discard device names and paths."""
    totals = {}
    if not isinstance(reply, list):
        return totals
    # Keep the private volume (virtio6) and any unknown devices out of reports.
    roles = {"virtio0": "vda", "virtio1": "vdb", "virtio2": "vdc", "virtio3": "vdd",
             "virtio4": "vde", "virtio5": "vdf", "virtio7": "vdh", "virtio8": "vdi"}
    for entry in reply:
        if not isinstance(entry, dict) or not isinstance(entry.get("device"), str):
            continue
        device = entry["device"]
        role = roles.get(device)
        match = re.fullmatch(r"gr86_[a-z0-9_]{8}_(src|dst)_disk", device)
        if match:
            role = "usb_release" if match[1] == "src" else "usb_marker"
        if not role:
            continue
        stats = entry.get("stats")
        if not isinstance(stats, dict):
            continue
        names = ("rd_bytes", "wr_bytes", "rd_operations", "wr_operations")
        if all(type(stats.get(k)) is int and 0 <= stats[k] < 2**64 for k in names):
            totals[role] = {k: stats[k] for k in names}
    return totals


class WhpxQmp:
    """One writer serializes input, scanout and quit. Keep draining until EOF."""

    # Only these QAPI ShutdownCause values may leave the reader.
    CAUSES = frozenset(("none", "host-error", "host-qmp-quit", "host-qmp-system-reset",
                        "host-signal", "host-ui", "guest-shutdown", "guest-reset",
                        "guest-panic", "subsystem-reset", "snapshot-load"))

    def __init__(self, proc, *, virtual_controller=False, prompt_check=False, manual_compare=False,
                 paired_first_request=False, paired_projection=False, auto_virtual_pair=False):
        self.proc = proc
        self.virtual_controller = virtual_controller
        self.prompt_check = prompt_check
        self.manual_compare = manual_compare
        self.paired_first_request = paired_first_request
        self.paired_projection = paired_projection
        self.auto_virtual_pair = auto_virtual_pair
        self.auto_pair_done = False
        self.started = time.monotonic_ns()
        self.stopping = threading.Event()
        self.lock = threading.Lock()
        self.replies = Queue()
        self.reader = self.writer = None
        self.pending = None
        # All timestamps are host observations in ms since this peer started.
        # No QMP message, arguments, error description or guest text is saved.
        self.status = dict(request=None, request_ms=None, already_exited=None,
                           pending_at_request=None, pending_at_fallback=None,
                           ready_ms=None, observation_error=False, quit_sent_ms=None,
                           quit_write_error=False, quit_reply="unknown", quit_reply_ms=None,
                           shutdown_ms=None, shutdown_reason="unknown", shutdown_guest=None,
                           reader="running", reader_end_ms=None, reader_drained=False,
                           writer_done=False, fallback="none", terminate_ms=None,
                           terminate_error=False, kill_ms=None, kill_error=False,
                           exit_ms=None, exit_code=None, result=None)

    def ms(self):
        return (time.monotonic_ns() - self.started) // 1_000_000

    def start(self, run, probe="off", controls=None):
        self.reader = start_thread(self._read)
        self.writer = start_thread(self._work, run, probe, controls)

    def _read(self):
        state = "eof"
        try:
            while line := self.proc.stdout.readline(65536):
                msg = json.loads(line)
                if not isinstance(msg, dict):
                    raise ValueError
                if "event" in msg:
                    if msg["event"] == "SHUTDOWN" and self.status["shutdown_ms"] is None:
                        data = msg.get("data")
                        data = data if isinstance(data, dict) else {}
                        why, guest = data.get("reason"), data.get("guest")
                        with self.lock:
                            self.status.update(
                                shutdown_ms=self.ms(),
                                shutdown_reason=why if isinstance(why, str) and why in self.CAUSES
                                else "unknown",
                                shutdown_guest=guest if type(guest) is bool else None)
                            self.stopping.set()
                        self.replies.put(None)
                    continue
                if "QMP" in msg:
                    self.replies.put(("greeting", True))
                elif "return" in msg or "error" in msg:
                    op = msg.get("id")
                    if op == "quit":
                        self.status.update(quit_reply="ok" if "return" in msg else "error",
                                           quit_reply_ms=self.ms())
                    elif op == "query-blockstats":
                        self.replies.put((op, update_io_totals(msg.get("return"))))
                    elif op in ("qmp_capabilities", "screendump", "input-send-event"):
                        self.replies.put((op, "return" in msg))
        except (OSError, ValueError, RecursionError):
            state = "error"
        finally:
            with self.lock:
                self.status.update(reader=state, reader_end_ms=self.ms())
                self.stopping.set()
            self.replies.put(None)

    def _write(self, op, args):
        message = {"execute": op, "arguments": args, "id": op}
        self.proc.stdin.write(json.dumps(message).encode("ascii") + b"\r\n")
        self.proc.stdin.flush()

    def command(self, op, **args):
        # Only the writer calls this. Never hold the admission lock during
        # pipe I/O. A blocked command must not block the supervisor deadline.
        if (self.paired_projection and op != "qmp_capabilities" and
                (not self.auto_virtual_pair or
                 op not in ("screendump", "input-send-event") or
                 (self.auto_pair_done and op == "input-send-event"))):
            return None
        with self.lock:
            if (self.stopping.is_set() and op != "qmp_capabilities") or self._finished():
                return None
            self.pending = op
        try:
            self._write(op, args)
            reply = self.replies.get()
            if reply is None:
                return None
            if reply[0] != op:
                raise ValueError("unexpected QMP reply")
            return reply[1]
        finally:
            with self.lock:
                self.pending = None

    def _finished(self):
        return (self.status["reader"] != "running" or self.status["shutdown_ms"] is not None
                or self.status["fallback"] != "none" or self.proc.poll() is not None)

    def _work(self, run, probe, controls):
        try:
            if self.replies.get() != ("greeting", True):
                return
            # Negotiation is also required to quit during early startup.
            if not self.command("qmp_capabilities"):
                return
            self.status["ready_ms"] = self.ms()
            print("GR86_WHPX_QMP_READY=1", flush=True)
            # The optional virtual navigation ends immediately after Add
            # Device. One private frame can then confirm visible video.
            if not self.stopping.is_set() and self.auto_virtual_pair:
                observe_auto_pair(self, run)
                if self.paired_projection and self.auto_pair_done:
                    observe_projection_frame(self, run)
            elif not self.stopping.is_set() and not (self.paired_first_request or self.paired_projection):
                if self.manual_compare:
                    from a14_post_pair_frame import serve
                    serve(self, run)
                else:
                    observe(self, run, probe, controls)
        except (OSError, ValueError):
            self.status["observation_error"] = True
            if self.proc.poll() is None:
                print("GR86_WHPX_QMP_OBSERVATION=unknown", flush=True)
        finally:
            # Local VGA/file errors must not abandon a working QMP channel.
            self.stopping.wait()
            with self.lock:
                should_quit = self.status["ready_ms"] is not None and not self._finished()
            if should_quit:
                sent = self.ms()
                try:
                    self._write("quit", {})
                    self.status["quit_sent_ms"] = sent
                except (OSError, ValueError):
                    self.status["quit_write_error"] = True

    def note_exit(self):
        with self.lock:
            if self.status["exit_ms"] is None and self.proc.returncode is not None:
                self.status.update(exit_code=self.proc.returncode, exit_ms=self.ms())
            self.stopping.set()


def home_settings_available(data):
    """Match three 48px icon interiors from the known, disconnected A14 Home.

    Ignore the clock and wallpaper. No tap on Caution, an unknown layout or
    an application. Only used by an explicitly requested headless UI test.
    """
    if not data or LinuxVgaObserver.content(data) != "other_pixels":
        return False
    rgb = memoryview(data)[-800 * 480 * 3:]
    digest = hashlib.sha256()
    for x, cy in ((130, 322), (130, 141), (668, 141)):
        for y in range(cy - 24, cy + 24):
            digest.update(rgb[(y * 800 + x - 24) * 3:(y * 800 + x + 24) * 3])
    return digest.hexdigest() == "9e651ac9c451d406f746920c39b018e1ab55a9495449c92fcd80f3a212fc0a88"


def settings_button(qmp, down, point=(130, 322)):
    events = []
    if down:
        for axis, coord, extent in (("x", point[0], 799), ("y", point[1], 479)):
            value = (coord * 32767 + extent - 1) // extent
            events.append({"type": "abs", "data": {"axis": axis, "value": value}})
    events.append({"type": "btn", "data": {"button": "left", "down": down}})
    return qmp.command("input-send-event", events=events)


def observe_auto_pair(qmp, run):
    """Drive only stock pre-phone screens on an isolated virtual controller."""
    from a14_controls import identify, patch_hash

    frame = run / "auto-virtual-pair.ppm"
    stage = "entry"
    stage_started = time.monotonic()
    stall_saved = False
    caution_title = "84d4bb8047fcbcf71d9b9facc83c4cc0428949b0b42dfc10f36e6b1fd3080ace"
    caution_button = "5e1157e60bbaa79bdfdaaf183fa67b93a65ed266746eb371afee2ce0d1208654"
    try:
        while not qmp.stopping.is_set():
            if frame.exists():
                raise ValueError("stale virtual pairing frame")
            if qmp.command("screendump", filename=str(frame), format="ppm") is not True:
                return
            try:
                if not frame.is_file() or frame.stat().st_size != 1152015:
                    data = None
                else:
                    data = frame.read_bytes()
            finally:
                frame.unlink(missing_ok=True)
            if data is None:
                qmp.stopping.wait(0.5)
                continue
            rgb = memoryview(data)[-800 * 480 * 3:]
            caution = (stage == "entry" and
                       patch_hash(rgb, 300, 40, 200, 50) == caution_title and
                       patch_hash(rgb, 305, 394, 189, 51) == caution_button)
            home = home_settings_available(data)
            view = identify(data, home)
            if (stage == "phone_add" and view != "phone-add" and not stall_saved
                    and time.monotonic() - stage_started >= 12):
                # Keep one local frame to diagnose a changed stock UI state.
                # The display may contain a device name, so never print it.
                (run / "auto-virtual-pair-stalled.ppm").write_bytes(data)
                print("GR86_AUTO_PAIR stalled_view=" + view, flush=True)
                stall_saved = True
            point = None
            if caution:
                point, stage = (400, 420), "home"
            elif stage in ("entry", "home") and view == "home":
                point, stage = (488, 141), "phone_add"
            elif stage == "phone_add" and view == "phone-add":
                point, stage = (215, 292), "done"
            if point is None:
                qmp.stopping.wait(0.5)
                continue
            pressed = settings_button(qmp, True, point)
            try:
                if pressed is not True:
                    return
                qmp.stopping.wait(0.08)
            finally:
                released = settings_button(qmp, False)
            if released is not True:
                return
            print("GR86_AUTO_PAIR navigation=" + stage, flush=True)
            stage_started = time.monotonic()
            if stage == "done":
                qmp.auto_pair_done = True
                return
    finally:
        frame.unlink(missing_ok=True)


def observe_projection_frame(qmp, run):
    """Save one private QEMU frame only after the guest maps video surface 5633."""
    serial = run / "linux-serial.log"
    frame = run / "carplay-video-private.ppm"
    cursor = 0
    marker = b"GR86_IVI_VIDEO_OVERLAY mapped=1 surface=5633"
    tail = b""
    while not qmp.stopping.is_set():
        if serial.is_file():
            with serial.open("rb") as stream:
                stream.seek(cursor)
                chunk = stream.read()
                cursor = stream.tell()
            if marker in tail + chunk:
                qmp.stopping.wait(0.8)
                if qmp.stopping.is_set():
                    return
                if qmp.command("screendump", filename=str(frame), format="ppm") is True:
                    if frame.is_file() and frame.stat().st_size == 1152015:
                        print("GR86_CARPLAY_FRAME private_capture=1", flush=True)
                        return
                frame.unlink(missing_ok=True)
                print("GR86_CARPLAY_FRAME private_capture=unknown", flush=True)
                return
            tail = chunk[-len(marker):]
        qmp.stopping.wait(0.2)


def settings_probe_ready(run, probe):
    if probe == "home":
        return True
    if probe not in ("slm", "minute"):
        return False
    for log in run.glob("qnx-stockpair-*/serial.log"):
        if not re.search(rb"GR86_TRACE_PATH t=\d+ errno=0 /dev/shmem/slm_complete\b",
                         log.read_bytes()):
            continue
        if probe == "slm":
            return True
        events = log.with_name("qnx-air-path.log")
        if events.is_file() and b" event=tmm_minute_set n=2\n" in events.read_bytes():
            return True
    return False


def observe(qmp, run, probe="off", controls=None):
    """Observe scanout and accept explicit, validated panel or test input."""
    nav = None
    if controls is not None:
        from a14_controls import Navigation
        nav = Navigation(controls, virtual_controller=qmp.virtual_controller)
        nav.stock_usb = getattr(qmp, "stock_usb", False)
        nav.dsp_trial = getattr(qmp, "dsp_trial", False)
    frame = run / "linux-whpx.ppm"
    serial = run / "linux-serial.log"
    vga = LinuxVgaObserver(run)
    clicked = False
    # Cumulative observation only. No byte, time or progress threshold is
    # allowed to start a guest action or advance the stock update state.
    sample_io = getattr(qmp, "stock_usb", False) is True
    next_io = 0.0
    while not qmp.stopping.is_set():
        if sample_io and time.monotonic() >= next_io:
            disks = qmp.command("query-blockstats")
            if disks is None or qmp.stopping.is_set():
                return
            try:
                with (run / "stock-usb-io.jsonl").open("a", encoding="ascii") as stream:
                    stream.write(json.dumps({"ms": qmp.ms(), "disks": disks}) + "\n")
            except OSError:
                sample_io = False
                print("GR86_STOCK_USB_IO=unknown", flush=True)
            next_io = time.monotonic() + 5
        if nav:
            nav.prepare()
        ok = qmp.command("screendump", filename=str(frame), format="ppm")
        if ok is None or qmp.stopping.is_set():
            return
        data = None
        if ok and frame.is_file() and frame.stat().st_size <= 16 * 1024 * 1024:
            data = frame.read_bytes()
        vga.record(data, time.monotonic())
        prompt_tap = bool(nav and getattr(qmp, "prompt_check", False)
                          and nav.pending == b"ADD_DEVICE")
        point = nav.observe(data, home_settings_available(data)) if nav else None
        selection = (not point and probe != "off" and not clicked
                     and home_settings_available(data) and settings_probe_ready(run, probe))
        if selection:
            clicked = True
            point = (130, 322)
        if not point:
            # Sample cadence only. No decision in either guest waits for this.
            if nav:
                nav.complete()
                nav.wait(0.5)
            else:
                qmp.stopping.wait(0.5 if clicked else 2)
            continue

        start = serial.stat().st_size
        pressed = settings_button(qmp, True, point)
        if pressed is None or qmp.stopping.is_set():
            return
        if selection:
            print("GR86_SETTINGS_SELECTION=" + probe, flush=True)
        # The USB tablet is polled. Release after receipt or the bounded
        # observation window, unless the supervisor has stopped all input.
        observed = False
        try:
            stop_at = time.monotonic() + 1
            if pressed:
                with serial.open("rb") as stream:
                    while time.monotonic() < stop_at and not qmp.stopping.is_set():
                        stream.seek(max(start, stream.seek(0, 2) - 16384))
                        if b"GR86_TABLET_PRESS touch=1 surface=1" in stream.read(16384):
                            observed = True
                            break
                        qmp.stopping.wait(0.02)
        finally:
            released = settings_button(qmp, False) if not qmp.stopping.is_set() else None
            if nav:
                nav.complete()
        if released is None:
            return
        if prompt_tap:
            # No stored comparison screen or further automated touches.
            nav.publish("prompt-isolated")
            return
        print("GR86_SETTINGS_TABLET=" + ("observed" if observed else "unknown"), flush=True)
        print("GR86_SETTINGS_RELEASE=" + ("accepted" if released else "unknown"), flush=True)


def start_thread(fn, *args):
    thread = threading.Thread(target=fn, args=args, daemon=True)
    thread.start()
    return thread


def messages(stream, queue):
    for line in stream:
        queue.put(line.decode("utf-8", "replace").strip())
    queue.put(None)


def end_linux(qmp, run, *, cleanup=False):
    """Fit graceful exit, any host escalation and the drain in the peer's 15 s window."""
    proc, status = qmp.proc, qmp.status
    with qmp.lock:
        status.update(request="cleanup" if cleanup else "qnx_exit", request_ms=qmp.ms(),
                      already_exited=proc.poll() is not None, pending_at_request=qmp.pending)
        qmp.stopping.set()

    for action, seconds in ((None, 8), ("terminate", 2), ("kill", 2)):
        if proc.poll() is not None:
            break
        if action:
            with qmp.lock:
                if status["fallback"] == "none":
                    status["pending_at_fallback"] = qmp.pending
                status["fallback"] = action
                status[action + "_ms"] = qmp.ms()
            try:
                getattr(proc, action)()
            except OSError:
                # The process may have exited between the poll and the signal.
                status[action + "_error"] = True
        try:
            proc.wait(timeout=seconds)
            break
        except subprocess.TimeoutExpired:
            continue

    proc.poll()
    qmp.note_exit()
    qmp.replies.put(None)
    for thread in (qmp.reader, qmp.writer):
        if thread is not None:
            thread.join(timeout=0.5)
    status["reader_drained"] = status["reader"] == "eof"
    status["writer_done"] = qmp.writer is None or not qmp.writer.is_alive()
    code = status["exit_code"]
    # An attempted host stop is a failed run even if a racing exit returned 0.
    # Keep the actual process result in the established completion marker.
    result = code if code is not None else 1
    if status["fallback"] != "none" and result == 0:
        result = 1
    status["result"] = result
    (run / "linux-qemu-shutdown.json").write_text(
        json.dumps(status, sort_keys=True) + "\n", encoding="ascii")
    if code is not None:
        (run / "linux-qemu-exit.txt").write_text(f"{code}\n", encoding="ascii")
    return result


def _parse_args(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", required=True, type=Path)
    parser.add_argument("--base-sha256")
    parser.add_argument("--disks", required=True, type=Path)
    parser.add_argument("--control", required=True, type=Path)
    parser.add_argument("--display", choices=("none", "gtk"), required=True)
    parser.add_argument("--linux-cpus", type=int, choices=(2, 3), default=2)
    parser.add_argument("--linux-clock", choices=("default", "tsc", "a14"), default="default")
    parser.add_argument("--drm-cpu", choices=("default", "0", "1"), default="default")
    parser.add_argument("--linux-memory-mib", choices=(1024, 2048, 3072), type=int, default=1024)
    parser.add_argument("--test-usb-media", action="store_true")
    parser.add_argument("--stock-update-usb", action="store_true")
    parser.add_argument("--dsp-update-trial", action="store_true")
    parser.add_argument("--projection-link", action="store_true")
    parser.add_argument("--hydra-card", action="store_true")
    parser.add_argument("--hydra-uart", action="store_true")
    parser.add_argument("--virtual-controller", action="store_true")
    parser.add_argument("--discovery-check", action="store_true")
    parser.add_argument("--service-check", action="store_true")
    parser.add_argument("--two-acl", action="store_true")
    parser.add_argument("--prompt-check", action="store_true")
    parser.add_argument("--bench-host", choices=("decline", *_MANUAL_HOSTS))
    parser.add_argument("--paired-first-request", action="store_true")
    parser.add_argument("--paired-projection", action="store_true")
    parser.add_argument("--auto-virtual-pair", action="store_true")
    parser.add_argument("--mic2", choices=("low", "high"))
    parser.add_argument("--controller-check", action="store_true")
    parser.add_argument("--receiver-link", action="store_true")
    parser.add_argument("--receiver-check", action="store_true")
    parser.add_argument("--phone-port-check", action="store_true")
    parser.add_argument("--phone-link-check", choices=("local", "paired"))
    parser.add_argument("--media-check", action="store_true")
    parser.add_argument("--settings-probe", choices=("off", "home", "slm", "minute"), default="off")
    parser.add_argument("docker", nargs=argparse.REMAINDER)
    argv = sys.argv[1:] if argv is None else argv
    args = parser.parse_args(argv)
    # Retain older local option abbreviations, but require an explicit host
    # opt-in before the Docker argument tail to permit any paired phone use.
    host_args = argv[:len(argv) - len(args.docker)]
    if args.paired_first_request and "--paired-first-request" not in host_args:
        parser.error("spell out --paired-first-request to select the Windows phone helper")
    if args.paired_projection and "--paired-projection" not in host_args:
        parser.error("spell out --paired-projection to select the paired phone and Wi-Fi")
    if args.auto_virtual_pair and (args.display != "gtk" or not args.receiver_link
                                   or not args.virtual_controller or args.bench_host != "compare-iap"
                                   or not args.two_acl):
        parser.error("automatic pairing requires a visible private compare-iap controller")
    if args.paired_projection and (args.paired_first_request or args.mic2 != "high" or not args.base_sha256):
        parser.error("paired projection requires its pinned base, MIC2 high and no first-request check")
    if (args.paired_first_request or args.paired_projection) and (
            args.display != "gtk" or not args.receiver_link or not args.projection_link
            or not args.virtual_controller or args.bench_host != "compare-iap" or not args.two_acl
            or args.settings_probe != "off" or args.controller_check or args.receiver_check
            or args.media_check or args.discovery_check or args.service_check or args.prompt_check
            or args.phone_port_check or args.phone_link_check):
        parser.error("paired phone requires visible receiver-link, compare-iap and two ACL buffers")
    if args.base_sha256 is not None and not re.fullmatch(r"[0-9a-f]{64}", args.base_sha256):
        parser.error("invalid launcher base digest")
    if args.bench_host == "compare-capabilities" and (not args.receiver_link or not args.two_acl):
        parser.error("compare-capabilities requires receiver-link, two ACL buffers and no other probes")
    if args.mic2 is not None and not args.hydra_card:
        parser.error("the GPIO board requires the private SDIO model")
    if args.settings_probe != "off" and args.display != "none":
        parser.error("Settings replay is only available to the headless pair")
    if args.controller_check and (not args.projection_link or args.display != "none"):
        parser.error("the simulated controller needs a headless, isolated link")
    if args.media_check and not args.controller_check:
        parser.error("media check requires the local test controller")
    if args.receiver_link and (not args.projection_link or args.controller_check or args.media_check):
        parser.error("paired receiver requires its own monitored projection link")
    if args.receiver_check and (not args.receiver_link or args.display != "none"):
        parser.error("receiver check requires a separate headless receiver link")
    if args.phone_port_check and (not args.receiver_check or not args.virtual_controller
                                  or args.bench_host or args.discovery_check):
        parser.error("phone port requires isolated receiver and virtual telephone UART")
    if args.phone_link_check and (not args.receiver_link or not args.virtual_controller
            or args.display != "none" or args.bench_host or args.phone_port_check
            or args.discovery_check or args.service_check or args.prompt_check
            or (args.phone_link_check == "paired" and args.receiver_check)):
        parser.error("phone link requires its own headless receiver and virtual telephone UART")
    if args.hydra_card and not args.projection_link:
        parser.error("the SDIO card needs the projection controller")
    if args.hydra_uart and not args.hydra_card:
        parser.error("the UART peer needs the SDIO card")
    if args.virtual_controller and not args.hydra_uart:
        parser.error("the virtual controller requires the UART peer")
    args.manual_host = args.bench_host if args.bench_host in _MANUAL_HOSTS else None
    if args.bench_host and (
            not args.virtual_controller or args.discovery_check or args.settings_probe != "off"
            or (args.bench_host == "decline" and not args.controller_check)
            or (args.manual_host and args.display != "gtk")):
        parser.error("the private host needs a dedicated visible or headless run")
    if args.discovery_check and (not args.virtual_controller or args.display != "none"):
        parser.error("discovery check requires a headless virtual controller")
    if args.two_acl and not (args.service_check or args.manual_host):
        parser.error("two ACL buffers require a private service check or comparison")
    if args.service_check and not args.discovery_check:
        parser.error("service check requires private discovery")
    if args.prompt_check and (not args.discovery_check or args.service_check or not args.controller_check
                              or args.settings_probe != "off"):
        parser.error("prompt check requires a dedicated isolated discovery run")
    cli = args.docker[1:] if args.docker[:1] == ["--"] else args.docker
    if cli[:4] != ["run", "--rm", "--network", "none"] or cli[-1:] != ["--whpx-linux"]:
        parser.error("use the isolated stock-pair launcher")
    return args, cli


def _portable_windows_sha():
    return json.loads((TMP / "a14-home/runtime.local.json").read_text("ascii"))["windows"]


def main():
    args, cli = _parse_args()
    if args.dsp_update_trial and (
            not args.stock_update_usb or not args.test_usb_media or args.display != "none"
            or args.virtual_controller or args.hydra_card or args.phone_link_check
            or args.phone_port_check or args.receiver_link or args.paired_projection
            or "--update-gdb" in cli or "--network" not in cli or cli[cli.index("--network")+1:][:1] != ["none"]
            or not {"--ram-qnx-inputs", "--passive-stock-observation", "--hv-backup",
                    "--restart-digest", "--stock-update-usb"}.issubset(cli)):
        raise ValueError("DSP trial is restricted to the disposable offline USB fixture")
    if args.stock_update_usb and not args.test_usb_media:
        raise ValueError("stock update USB requires the two-drive emulator profile")
    # Resolve the supervisor's budget before reserving disks or starting a host.
    duration = int(cli[cli.index("--duration") + 1]) + int(cli[cli.index("--session-seconds") + 1])
    disks = checked(args.disks, r"stock-linux-pair\.[A-Za-z0-9]{8}")
    base = checked(args.base, r"stock-linux-pair\.[A-Za-z0-9]{8}/root-air-transmitter\.img")
    if args.paired_projection:
        _check_projection_base(base, args.base_sha256)
    control = checked(args.control, r"qnx-serial-rpc\.[a-f0-9]{32}")
    hydra_exe = None
    if args.hydra_card:
        from sdio_lab.whpx_runtime import verify
        hydra_exe = verify(north=args.mic2 is not None)
    for path, digest in [(KERNEL, KERNEL_SHA)] + ([] if hydra_exe else [(QEMU, _portable_windows_sha())]):
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError("unexpected A14 kernel or Windows QEMU")
    # The existing PS1 pins the staged root, helper and QNX executable.
    # Refuse reused writable peers, even if manually invoked.
    with (disks / "whpx-owner").open("x") as out:
        out.write("WHPX Linux disposable peer\n")
    media = None
    if args.test_usb_media:
        from a14_usb_media import create_usb_media
        media = create_usb_media()
    if args.stock_update_usb:
        with (disks / "block-map.txt").open("a", encoding="ascii") as audit:
            audit.write("WHPX update profile override: vda/vdb use separate temporary "
                        "3500 MiB snapshots of the prepared A14 root. vdb.img unused.\n")
    name = "gr86-whpx-" + uuid.uuid4().hex
    events = Queue()
    linux = run = peer = panel_ui = feed = fixture = receiver = qmp = uart = phone_port = None
    projection = None
    owners = ExitStack()
    linux_result = None
    stopped = False
    requested = False
    docker = subprocess.Popen(["docker", "run", "--name", name, "-i", *cli[1:]],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              bufsize=0, cwd=ROOT)
    try:
        start_thread(messages, docker.stderr, events)
        until = time.monotonic() + duration + 60
        while time.monotonic() < until:
            try:
                line = events.get(timeout=0.25)
            except Empty:
                if linux is not None and linux.poll() is not None and not stopped and not requested:
                    requested = True
                    qmp.note_exit()
                    print(f"GR86_WHPX_WINDOW_EXIT={linux.returncode}", flush=True)
                    subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("gr86_serial_rpc.py")),
                                    "--control-dir", str(control), "--stop"], cwd=ROOT, timeout=45)
                    until = min(until, time.monotonic() + 20)
                continue
            if line is None:
                break
            if line.startswith("GR86_"):
                print(line, flush=True)
            match = re.fullmatch(r"GR86_DUALPAIR_RUN=/opt/out/(qnx-linux-vmvga\.[a-z0-9_]{8})", line)
            if match:
                run = checked(TMP / "qnx-linux-vmvga-runs" / match[1],
                              r"qnx-linux-vmvga-runs/qnx-linux-vmvga\.[a-z0-9_]{8}")
            elif line == "GR86_DUALPAIR_WHPX_READY=1" and run and linux is None:
                # Keep factory Ethernet, the optional metadata feed and QMP
                # on independent transports. Neither NIC provides host routing.
                if args.projection_link:
                    from a14_projection_link import BootFeed
                    if args.controller_check:
                        from a14_controller_check import ControllerCheck
                        fixture = ControllerCheck(run, media_check=args.media_check)
                    if args.receiver_check:
                        from a14_receiver_check import ReceiverCheck
                        receiver = ReceiverCheck(run)
                    elif args.receiver_link:
                        from a14_paired_receiver import PairedReceiver
                        receiver = PairedReceiver(run)
                    if receiver is not None:
                        owners.callback(receiver.close)
                    feed = BootFeed(run, receiver or fixture)
                if args.hydra_uart:
                    from radio_peer.runtime import UartPeer
                    with ExitStack() as handoff:
                        options = {}
                        if args.paired_projection:
                            from a14_projection_session import PairedProjection
                            projection = PairedProjection(run)
                            owners.callback(projection.close)
                            # The child inherits its copy during construction.
                            child = projection.child_socket
                            handoff.callback(child.close)
                            options["projection_socket"] = child
                        uart = UartPeer(run, virtual_controller=args.virtual_controller,
                                        discovery_check=args.discovery_check,
                                        service_check=args.service_check, prompt_check=args.prompt_check,
                                        bench_host=args.bench_host, two_acl=args.two_acl,
                                        paired_first_request=args.paired_first_request,
                                        auto_virtual_pair=args.auto_virtual_pair, **options)
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                    listener.bind(("127.0.0.1", 0))
                    listener.listen(1)
                    listener.settimeout(0.25)
                    cmd = client_command(run, disks, base, listener.getsockname()[1],
                                         args.display, args.linux_cpus, args.linux_clock,
                                         None if args.drm_cpu == "default" else int(args.drm_cpu),
                                         memory_mib=args.linux_memory_mib, usb_media=media,
                                         stock_update_usb=args.stock_update_usb,
                                         use_hv_map="--hv-boot-profile" in cli,
                                         projection_link=args.projection_link,
                                         feed_port=feed.port if feed else None, fixture=fixture,
                                         receiver=receiver,
                                         hydra_exe=hydra_exe, uart_port=uart.port if uart else None,
                                         mic2=args.mic2, bench_compare=args.manual_host)
                    if args.phone_port_check:
                        from a14_phone_port import PhonePortCheck
                        phone_port = PhonePortCheck(run)
                        phone_port.attach(cmd)
                    elif args.phone_link_check:
                        from a14_phone_link import PhoneLinkCheck
                        phone_port = PhoneLinkCheck(run, use_phone=args.phone_link_check == "paired")
                        phone_port.attach(cmd)
                    if projection is not None:
                        projection.attach(cmd)
                    profile = dict(cpus=args.linux_cpus, clock=args.linux_clock, display=args.display,
                                   launcher_base_sha256=args.base_sha256,
                                   drm_cpu=args.drm_cpu, memory_mib=args.linux_memory_mib,
                                   usb_fixtures=media.directory.name if media else None,
                                   projection_link=args.projection_link,
                                   controller_check=args.controller_check,
                                   receiver_link=args.receiver_link, receiver_check=args.receiver_check,
                                   phone_port_check=args.phone_port_check,
                                   phone_link_check=args.phone_link_check,
                                   paired_first_request=args.paired_first_request,
                                   paired_projection=args.paired_projection,
                                   auto_virtual_pair=args.auto_virtual_pair,
                                   hydra_card=bool(hydra_exe),
                                   mic2=args.mic2,
                                   hydra_uart=bool(uart),
                                   virtual_controller=args.virtual_controller,
                                   two_acl=args.two_acl,
                                   prompt_check=args.prompt_check,
                                   bench_host=args.bench_host,
                                   media_check=args.media_check,
                                   settings=args.settings_probe, video_memory_mb=16)
                    with (run / "whpx-profile.json").open("x", encoding="ascii") as output:
                        json.dump(profile, output, sort_keys=True)
                    with (run / "linux-qemu.log").open("xb") as errors:
                        env = dict(os.environ, TMP=str(run), TEMP=str(run), TMPDIR=str(run))
                        prefix = hydra_exe.parent if hydra_exe else ROOT / "tools/qemu-win/runtime"
                        env["GSETTINGS_SCHEMA_DIR"] = str(prefix / "share/glib-2.0/schemas")
                        env["GSETTINGS_BACKEND"] = "memory"
                        env["XDG_CACHE_HOME"] = str(run)
                        linux = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                 stderr=errors, cwd=ROOT, env=env)
                    qmp = WhpxQmp(linux, virtual_controller=args.virtual_controller,
                                  prompt_check=args.prompt_check or args.bench_host == "decline",
                                  manual_compare=bool(args.manual_host),
                                  paired_first_request=args.paired_first_request,
                                  paired_projection=args.paired_projection,
                                  auto_virtual_pair=args.auto_virtual_pair)
                    qmp.stock_usb = args.stock_update_usb and args.display == "none"
                    qmp.dsp_trial = args.dsp_update_trial
                    qmp.start(run, args.settings_probe, control if "--model-panel" in cli else None)
                    if phone_port is not None:
                        phone_port.start(linux, docker, until)
                    while linux.poll() is None and docker.poll() is None and time.monotonic() < until:
                        try:
                            peer, _ = listener.accept()
                            break
                        except socket.timeout:
                            continue
                if peer is None:
                    raise RuntimeError("Windows QEMU did not open its private NIC. See linux-qemu.log.")
                peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                for direction in (True, False):
                    start_thread(forward, peer, docker, direction)
                if fixture:
                    fixture.connect(linux, docker, until)
                if receiver:
                    receiver.connect(linux, docker, until)
                if feed:
                    feed.connect(linux, docker, until)
                if projection is not None:
                    projection.start(linux, docker, receiver, until)
                print("GR86_WHPX_LINUX_LINK=connected", flush=True)
                if "--model-panel" in cli and args.display == "gtk":
                    from a14_controls import start_panel
                    try:
                        panel_ui = start_panel(ROOT, run, control, linux)
                        print("GR86_WHPX_PANEL_STARTED=1", flush=True)
                    except (OSError, subprocess.SubprocessError):
                        print("GR86_WHPX_PANEL_STARTED=0", flush=True)
            elif line == "GR86_DUALPAIR_QNX_PROBE_EXIT=0" and qmp is not None and not stopped:
                # Retire the phone before its receiver, then stop the guest.
                # Each registered owner is consumed even on a close error.
                try:
                    owners.close()
                finally:
                    stopped = True
                    linux_result = end_linux(qmp, run)
                if qmp.status["exit_code"] is None:
                    raise RuntimeError("Windows QEMU exit was not confirmed")
            elif line and not line.startswith("GR86_"):
                with (disks / "whpx-control.log").open("a", encoding="utf-8") as out:
                    print(line, file=out)
        else:
            raise TimeoutError("paired supervisor deadline reached")
        result = docker.wait(timeout=10)
        if result or not stopped or linux_result is None:
            raise RuntimeError("incomplete WHPX pair. See the disposable disk directory for diagnostics.")
        if "GR86_A14_SAVE_UPDATE=1" in cli and linux_result == 0:
            from a14_update_checkpoint import finish
            finish(run, disks, any(s.startswith("GR86_A14_DSP_SHA256=") for s in cli))
        return linux_result
    finally:
        # Always retire both guest owners, even if a socket takes too long
        # to close on Windows. ExitStack preserves teardown order and errors.
        def stop_pair_host():
            if docker.poll() is None:
                try:
                    subprocess.run(["docker", "stop", "--time", "3", name], timeout=15,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                finally:
                    stop(docker)

        def stop_panel():
            if panel_ui is not None and panel_ui.poll() is None:
                try:
                    panel_ui.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    panel_ui.terminate()
                    panel_ui.wait(timeout=3)

        shutdown = ExitStack()
        try:
            shutdown.callback(stop_pair_host)
            shutdown.callback(stop_panel)
            for resource in (fixture, feed, peer, uart, phone_port):
                if resource is not None:
                    shutdown.callback(resource.close)
            if qmp is not None and not stopped:
                shutdown.callback(end_linux, qmp, run, cleanup=True)
            elif linux is not None and not stopped:
                # A failure between Popen and QMP construction still owns Linux.
                shutdown.callback(stop, linux)
            shutdown.push(owners)
        finally:
            # A new with-block here would pass no active error to ExitStack
            # and lose the receiver failure if another close also raised.
            shutdown.__exit__(*sys.exc_info())


if __name__ == "__main__":
    raise SystemExit(main())
