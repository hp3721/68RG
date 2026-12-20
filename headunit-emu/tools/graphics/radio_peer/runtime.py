"""One loopback-only virtual UART endpoint, tied to one Linux QEMU process."""
import hashlib
import json
import os
from pathlib import Path
from queue import Queue, Empty
import re
import socket
import subprocess
import sys
import threading

TMP = Path(__file__).resolve().parents[3] / "tmp"
_MANUAL_HOSTS = ("compare", "compare-hfp", "compare-iap", "compare-capabilities")


def verify():
    path = TMP / "a14-radio-target/release/gr86-radio-peer.exe"
    pin = TMP / "a14-home/uart-peer.sha256"
    if (path.resolve(strict=True) != path or pin.resolve(strict=True) != pin or
            hashlib.sha256(path.read_bytes()).hexdigest() != pin.read_text(encoding="ascii").strip()):
        raise ValueError("unexpected private A14 UART build")
    return path


def _start_backend(command, projection_socket, **options):
    """Only the optional bench host inherits a duplicate, never the UART."""
    if projection_socket is None:
        return subprocess.Popen(command, **options)
    with projection_socket.dup() as private:
        handle = private.fileno()
        if handle <= 2:
            raise ValueError("invalid projection handle")
        if os.name == "nt":
            startup = subprocess.STARTUPINFO()
            startup.lpAttributeList = {"handle_list": [handle]}
            options.update(startupinfo=startup, close_fds=True)
            private.set_inheritable(True)
        else:
            options["pass_fds"] = (handle,)
        return subprocess.Popen([*command, "--projection-stream", str(handle)], **options)


class UartPeer:
    def __init__(self, run, *, virtual_controller=False, discovery_check=False, service_check=False,
                 prompt_check=False, bench_host=None, two_acl=False, paired_first_request=False,
                 projection_socket=None, auto_virtual_pair=False):
        if auto_virtual_pair and (bench_host != "compare-iap" or virtual_controller is not True
                                  or two_acl is not True):
            raise ValueError("automatic pairing requires the private compare-iap controller")
        if projection_socket is not None:
            if (not isinstance(projection_socket, socket.socket) or projection_socket.fileno() < 0
                    or bench_host != "compare-iap" or virtual_controller is not True
                    or two_acl is not True or paired_first_request is not False
                    or discovery_check or service_check or prompt_check):
                raise ValueError("projection needs its own two-buffer compare-iap host")
            if __package__:
                from .projection_stream import require_private_socket
            else:
                from projection_stream import require_private_socket
            require_private_socket(projection_socket)
        if type(paired_first_request) is not bool or (paired_first_request and (
                bench_host != "compare-iap" or virtual_controller is not True or two_acl is not True
                or discovery_check or service_check or prompt_check)):
            raise ValueError("paired first request requires a dedicated two-buffer compare-iap host")
        if bench_host == "compare-capabilities" and (virtual_controller is not True or two_acl is not True):
            raise ValueError("compare-capabilities requires the two-buffer virtual controller")
        if discovery_check and not virtual_controller:
            raise ValueError("discovery needs a separate virtual controller")
        if service_check and not discovery_check:
            raise ValueError("service check needs private discovery")
        if type(two_acl) is not bool or (two_acl and not (service_check or bench_host in _MANUAL_HOSTS)):
            raise ValueError("two ACL buffers require a private service check or comparison")
        if prompt_check and (not discovery_check or service_check):
            raise ValueError("prompt check requires its own virtual discovery run")
        if bench_host is not None and (bench_host not in ("decline", *_MANUAL_HOSTS)
                                       or not virtual_controller or discovery_check):
            raise ValueError("private test host needs an exclusive virtual controller")
        self.backend = None
        command = [str(verify())]
        if virtual_controller:
            backend = controller_command()
            command.append("--virtual-controller")
            if discovery_check:
                command.append("--discovery-check")
                if service_check:
                    command.append("--service-check")
                if prompt_check:
                    command.append("--prompt-check")
                backend.append("--pair-check")
            if bench_host:
                backend = [sys.executable, "-IBS", str(Path(__file__).with_name("bench_host.py")),
                           "--" + bench_host]
            if two_acl:
                backend.append("--two-acl")
            if auto_virtual_pair:
                backend.append("--auto-virtual-pair")
            if paired_first_request:
                backend.append("--paired-first-request")
        ready = Queue(maxsize=1)
        with (run / "uart-peer.log").open("xb") as events:
            self.process = subprocess.Popen(
                command, cwd=run, stdin=subprocess.PIPE if virtual_controller else subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=events,
                env=dict(os.environ, TMP=str(run), TEMP=str(run)),
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        def get_port():
            ready.put(self.process.stdout.readline(16))
        try:
            reader = threading.Thread(target=get_port, name="uart-port", daemon=True)
            reader.start()
            line = ready.get(timeout=10).strip()
            if not line.isdigit() or not 1024 <= int(line) <= 65535:
                raise RuntimeError("invalid virtual UART port")
            self.port = int(line)
            if virtual_controller:
                # The startup line is consumed before QEMU exists. Pass
                # the remaining binary streams directly to the controller.
                with ((run / "bench-host.log").open("xb") if bench_host
                      else open(os.devnull, "wb")) as progress:
                    self.backend = _start_backend(
                        backend, projection_socket, cwd=TMP.parent,
                        env=dict(os.environ, TMP=str(run), TEMP=str(run)),
                        stdin=self.process.stdout, stdout=self.process.stdin,
                        stderr=progress, creationflags=subprocess.CREATE_NO_WINDOW,
                    )
                self.process.stdin.close()
                self.process.stdout.close()
        except BaseException as error:
            self.close()
            if isinstance(error, Empty):
                raise TimeoutError("UART startup unknown") from error
            raise

    def close(self):
        try:
            self.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            self.process.wait(timeout=5)
        finally:
            self.process.stdout.close()
            if self.process.stdin:
                self.process.stdin.close()
            if self.backend:
                try:
                    self.backend.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.backend.terminate()
                    self.backend.wait(timeout=3)
                print(f"GR86_UART_EXIT peer={self.process.returncode} controller={self.backend.returncode}",
                      flush=True)


def controller_command():
    pin = TMP / "a14-home/controller.json"
    if pin.resolve(strict=True) != pin:
        raise ValueError("redirected virtual controller pin")
    cfg = json.loads(pin.read_text(encoding="ascii"))
    name = cfg["file"]
    if not re.fullmatch(r"tmp/(?:hci-reference|bluez-controller\.[A-Za-z0-9_]{8})/bt-controller", name):
        raise ValueError("unexpected local controller path")
    path = TMP.parent / name
    if path.resolve(strict=True) != path or hashlib.sha256(path.read_bytes()).hexdigest() != cfg["sha256"]:
        raise ValueError("unexpected BlueZ controller build")
    return ["wsl.exe", "-d", "Ubuntu", "--exec", "./" + name]


if __name__ == "__main__":
    verify()
    if "--virtual-controller" in sys.argv:
        controller_command()
    if "--bench-host" in sys.argv:
        from bench_pipe import verify_stack
        verify_stack()
