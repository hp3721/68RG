"""Contextual A14 front-panel shortcuts, limited to verified UI surfaces.

The physical Home switch travels through QNX, independently of this module.
These shortcuts use a fresh QEMU frame and the same virtual USB tablet as
the main window. They never send arbitrary coordinates or accept VM commands.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import subprocess
import time


def start_panel(root, run, control, guest):
    """Compile once per disposable visible session. No persisted UI setting."""
    compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    target = run / "A14Panel.exe"
    if target.exists() or not compiler.is_file():
        raise FileNotFoundError("A14 panel compiler or fresh staging folder unavailable")
    env = dict(os.environ, TEMP=str(run), TMP=str(run), TMPDIR=str(run))
    subprocess.run([str(compiler), "/nologo", "/target:winexe", "/optimize+", "/codepage:65001",
                    "/reference:System.Windows.Forms.dll", "/reference:System.Drawing.dll",
                    "/out:" + str(target), str(root / "tools/graphics/A14Panel.cs")],
                   cwd=root, stdin=subprocess.DEVNULL, capture_output=True, env=env,
                   creationflags=subprocess.CREATE_NO_WINDOW, check=True)
    return subprocess.Popen([str(target), str(control), str(guest.pid)], cwd=root, env=env,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


def patch_hash(rgb, x, y, w, h):
    digest = hashlib.sha256()
    for row in range(y, y + h):
        begin = (row * 800 + x) * 3
        digest.update(rgb[begin:begin + 3*w])
    return digest.hexdigest()


# English A14 mode heading including the complete top-left house button.
# Do not match the button alone, a submenu, or a dimmed modal background.
MODE_HEADERS = {
    "e40b3d12a3124f9dff709345772e6e2e00291f0cc5d65d16810d46510f31fc16": "factory",
    "446c6fb69c92a4884c2f038f8acda93782ba6646ee94c9e1cd848ec0c6ac39a3": "dealer",
}


def identify(data, home):
    if not data or not data.startswith(b"P6\n800 480\n255\n") or len(data) != 1152015:
        return "other"
    if home:
        return "home"
    rgb = memoryview(data)[-800 * 480 * 3:]
    mode = MODE_HEADERS.get(patch_hash(rgb, 43, 35, 521, 58))
    if mode:
        return mode
    # A14 English "No Device Connected" / "Do you want to add a device?"
    # Include both answers and the complete prompt. No clock or contacts.
    if patch_hash(rgb, 50, 162, 700, 158) == "d4749656e14a22abb44090dfc7e34a179fed9e3ef0c41ac9ff101b377e347413":
        return "phone-add"
    if (patch_hash(rgb, 120, 103, 550, 92) == "366d4c945f705defae91fdda743912e2b632312be5c606685dff838113a8210c"
            and patch_hash(rgb, 305, 394, 189, 51) == "d65370a04446da8f744fcdc89971befc7ce941e2fc9c65c5c2c0aae6196fe4b7"):
        return "phone-wait"
    # The stock dialog's close glyph is a separate control from its
    # navigation arrow. Never click a generic upper-left tab or a blank.
    if patch_hash(rgb, 702, 43, 43, 43) == "75bdc441e0b964aadac1703743a5d97035ef190b422dec498f66ca722bb97ab4":
        return "close"
    # A14 General tab strip. Check Clock separately, since the list scrolls.
    if patch_hash(rgb, 0, 60, 800, 50) == "0face36340f7ec25c60ac6978e7b3e2971ede8dbbd43dd83a84c79520b8f8881":
        if patch_hash(rgb, 29, 131, 154, 45) == "3b373529407cb575a6ae4163b708f8917c857aab809ebcd64bd36229704bf975":
            return "general-top"
        return "general"
    return "other"


TARGETS = {
    "home": {b"RADIO": (130, 141), b"MEDIA": (309, 141), b"PHONE": (488, 141),
             b"APPS": (668, 141), b"SETTINGS": (130, 322)},
    "general-top": {b"CLOCK": (315, 153), b"DISPLAY": (315, 291)},
    "close": {b"BACK": (723, 65)},
    "factory": {b"FACTORY_EXIT": (87, 65)},
    "dealer": {b"DEALER_EXIT": (87, 65)},
}


class Navigation:
    def __init__(self, control: Path, *, virtual_controller=False):
        self.virtual_controller = virtual_controller is True
        self.stock_usb = False
        self.dsp_trial = False
        self.dsp_requested = False
        self.directory = control / "navigation"
        self.directory.mkdir(mode=0o700)
        self.inbox = self.directory / "tap"
        self.panel = control / "panel"
        self.claimed = False
        self.previous = None
        self.pending = None
        self.publish("waiting")

    def publish(self, view):
        if view == self.previous:
            return
        try:
            path = self.directory / "state.tmp"
            path.write_text(view + "\n", encoding="ascii")
            os.replace(path, self.directory / "state")
            self.previous = view
        except PermissionError:
            # Windows may have the file open. The next frame refreshes it.
            pass

    def prepare(self):
        # Read requests *before* the next screendump so a shortcut cannot act
        # on a frame left over from the previous page. Keep the tap in place
        # through USB release so the panel can't start a concurrent gesture.
        self.pending = None
        if self.claimed:
            self.complete()
            if self.claimed:
                return
        if self.inbox.is_symlink() or not self.inbox.is_file():
            return
        try:
            with self.inbox.open("rb") as f:
                self.pending = f.read(16)
            self.claimed = True
        except OSError:
            self.pending = None

    def complete(self):
        if self.claimed:
            try:
                self.inbox.unlink(missing_ok=True)
            except PermissionError:
                return  # retry on the next frame without redispatch
            self.claimed = False

    def panel_idle(self):
        try:
            if (self.panel / "tap").exists():
                return False
            return (self.panel / "state").read_bytes().strip() in (b"ready", b"consumed")
        except OSError:
            return False

    def observe(self, data, home):
        view = identify(data, home)
        if self.stock_usb and view == "other" and data:
            # Bind the two different stock OK buttons to different pages.
            # Only the read-only stock-media lab can request file staging.
            frame = hashlib.sha256(data).hexdigest()
            if frame == "709c0cb7d1223b4c65ee676c2f0355ec58d242bfe18f88f1ad17ef4961b6f2fb":
                view = "update-initializing"
            elif frame == "9c3170c71bbb3e9b69aecc2ee319382a11e28993e900b207cde3ed649e48fe54":
                view = "update-detected"
            elif frame == "5e96fbdae65cae35ed5918391f81fb7afb0b320a0293f29a4cbe71bd8156dee1":
                view = "update-dsp-only"
        self.publish(view)
        action, self.pending = self.pending, None
        if action is None or (self.claimed and not self.panel_idle()):
            return
        point = TARGETS.get(view, {}).get(action)
        if self.stock_usb and view in ("update-initializing", "update-detected") and action == b"UPDATE_BACK":
            point = (87, 65)
        if self.stock_usb and view == "update-detected" and action == b"UPDATE_REVIEW":
            # Scene 801 requests staging. Never apply this to the 803
            # installation confirmation or to the initialization screen.
            point = (400, 420)
        if self.stock_usb and view == "update-dsp-only":
            # Exact English 803 page for DSP 00.00.00 -> 02.27.09, no
            # other entries. A separate, explicit one-shot lab request.
            if self.dsp_trial and not self.dsp_requested and action == b"TEST_DSP":
                self.dsp_requested = True
                point = (148, 420)
            elif action == b"UPDATE_CANCEL":
                point = (650, 420)
        # Stock USB tests can select an inspected dealer list row or scroll.
        # Bind the one-shot request to the exact rendered page. The title and
        # visible row text must still match when QMP takes the next frame.
        if self.stock_usb and view == "dealer" and len(action) == 16:
            target = {b'DN': (725, 403), b'UP': (725, 134),
                      **{f'R{i}'.encode(): (310, 130 + (i-1)*69) for i in range(1, 6)}}
            if action[2:] == hashlib.sha256(data).hexdigest()[:14].encode():
                point = target.get(action[:2])
        if view == "phone-add" and self.virtual_controller and action == b"ADD_DEVICE":
            point = (215, 292)
        if view == "phone-wait" and self.virtual_controller and action == b"CANCEL_ADD":
            point = (400, 420)
        if point:
            self.publish("waiting")
        return point

    def wait(self, seconds):
        until = time.monotonic() + seconds
        while not self.inbox.exists():
            left = until - time.monotonic()
            if left <= 0:
                break
            time.sleep(min(0.05, left))
