"""Private A14 front-panel chardev. Only named button taps enter QEMU."""
from __future__ import annotations

import os
from pathlib import Path
import select
import socket
import threading


TAPS = {b"HOME": b"H"}
CHORDS = {b"FACTORY": b"F", b"DEALER": b"D"}


class QemuPanel:
    """One socketpair for one ISA UART in the isolated QNX guest.

    Nothing here reads host input devices. The UI creates a single request by
    atomic rename in a fresh per-run directory. The virtual switch stays down
    until the guest asks for its next sample. Its reply means only that the
    sample was consumed, not that the app changed screens.
    """

    def __init__(self, control: Path):
        self.folder = control / "panel"
        self.folder.mkdir(mode=0o700)
        self.request = self.folder / "tap"
        self.navigation = control / "navigation" / "tap"
        self.peer, self.child = socket.socketpair()
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self._pump, daemon=True, name="A14-panel")
        self._publish("waiting")

    def append(self, argv: list[str]) -> None:
        argv.extend(("-chardev", f"socket,id=gr86_panel,fd={self.child.fileno()},server=off",
                     "-device", "isa-serial,id=gr86_panel_uart,index=1,chardev=gr86_panel"))

    def start(self):
        self.child.close()
        self.worker.start()

    def _publish(self, state):
        temporary = self.folder / "state.tmp"
        with temporary.open("x", encoding="ascii") as out:
            out.write(state + "\n")
        try:
            # On a Windows shared filesystem a concurrent reader may hold
            # a short-lived handle that prevents atomic replacement.
            # A switch request is never sent until its busy state is
            # visible. Retry only publication, never the switch operation.
            while True:
                try:
                    os.replace(temporary, self.folder / "state")
                    return
                except PermissionError:
                    if state in ("waiting", "closed"):
                        # No worker yet, or already shutting down.
                        if state == "closed":
                            return
                        raise
                    if self.stop.wait(0.005):
                        raise
        finally:
            temporary.unlink(missing_ok=True)

    def _take(self, *, accept=False, modes=False):
        try:
            if not self.request.exists():
                return None
            if not self.request.is_file() or self.request.is_symlink():
                raise ValueError("invalid panel request")
            with self.request.open("rb") as src:
                value = src.read(12)
            accept = accept and not self.navigation.exists()
            command = TAPS.get(value) if accept else None
            if accept and modes and value in CHORDS:
                command = CHORDS[value]
            if command:
                # Close the window for a second click before removing tap.
                self._publish("down" if command == b"H" else "busy")
            self.request.unlink()
            return command
        except FileNotFoundError:
            return None

    def _pump(self):
        # The small poll interval only checks for a Windows file rename.
        # Every advance of the button state requires a guest edge or ACK.
        expected = b"R"
        modes = False
        try:
            while not self.stop.is_set():
                if expected is None:
                    press = self._take(accept=True, modes=modes)
                    if press:
                        self.peer.sendall(press)
                        expected = press
                if not select.select([self.peer], [], [], 0.04)[0]:
                    continue
                reply = self.peer.recv(1)
                if not reply:
                    break
                if reply in (b"R", b"M"):
                    self._take()  # discard any preboot request on a new receiver
                    modes = reply == b"M"
                    expected = None
                    self._publish("ready")
                elif reply == expected:
                    if reply == b"H":
                        expected = reply.lower()
                        self.peer.sendall(expected)
                        self._publish("up")
                    else:
                        # For F/D the guest generates every intermediate
                        # sample and echoes only after releasing all keys.
                        self._take()  # discard duplicates queued while busy
                        expected = None
                        self._publish("consumed")
        except (OSError, ValueError):
            pass
        finally:
            self._publish("closed")

    def finish(self):
        self.stop.set()
        if self.worker.ident is not None:
            self.worker.join(timeout=2)
        self.child.close()
        self.peer.close()
        if self.worker.ident is None:
            self._publish("closed")
