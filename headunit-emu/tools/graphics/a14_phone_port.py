"""A diagnostic PCI UART separate from the A14 console and Hydra serial link.

There is no phone session on this path. The accepted socket alone means
QEMU started a chardev. Only the guest can initiate the fixed exchange.
"""
import json
import socket
import threading
import time

from a14_paired_receiver import _listener


def _expect(stream, message, active):
    while message and active():
        try:
            data = stream.recv(len(message))
        except socket.timeout:
            continue
        if not data or not message.startswith(data):
            raise ValueError("unexpected diagnostic reply")
        message = message[len(data):]
    if message or not active():
        raise TimeoutError


def exchange(stream, active):
    _expect(stream, b"GR86-PORT-HELLO\n", active)
    stream.sendall(b"GR86-PORT-READY\n")
    _expect(stream, b"GR86-PORT-DONE\n", active)


class PhonePortCheck:
    def __init__(self, run):
        self._path = run / "phone-port-check.json"
        self._stop = threading.Event()
        self._worker = None
        self._listener = _listener()

    def attach(self, command):
        args = command[command.index("-append") + 1].split()
        if ("gr86.receiver_link=1" not in args or "gr86.phone_port_check=1" in args
                or command.count("-serial") != 2 or "chardev:hydra_uart" not in command
                or any("pci-serial" in s for s in command)):
            raise ValueError("dedicated paired UARTs required")
        port = self._listener.getsockname()[1]
        command[command.index("-append") + 1] += " gr86.phone_port_check=1"
        command.extend([
            "-chardev", f"socket,id=phone_test,host=127.0.0.1,port={port},server=off,nodelay=on",
            "-device", "pci-serial,id=phone_pci,chardev=phone_test",
        ])

    def start(self, linux, docker, until):
        def active():
            return (not self._stop.is_set() and time.monotonic() < until
                    and linux.poll() is None and docker.poll() is None)

        self._worker = threading.Thread(target=self._run, args=(active,),
                                        name="paired-serial-check", daemon=True)
        self._worker.start()

    def _run(self, active):
        connected = False
        state = "unknown"
        try:
            while active():
                try:
                    stream, peer = self._listener.accept()
                except socket.timeout:
                    continue
                with stream:
                    self._listener.close()
                    if peer[0] != "127.0.0.1":
                        raise ValueError("unexpected guest transport")
                    connected = True
                    stream.settimeout(0.25)
                    exchange(stream, active)
                    state = "confirmed"
                break
        except TimeoutError:
            pass
        except ValueError:
            state = "unexpected"
        except OSError:
            if active():
                state = "transport_error"
        finally:
            self._listener.close()
            try:
                with self._path.open("x", encoding="ascii") as report:
                    json.dump(dict(scope="emulator", connected=connected, state=state), report)
                    report.write("\n")
            except OSError:
                print("GR86_PHONE_PORT report_unavailable=1", flush=True)

    def close(self):
        self._stop.set()
        self._listener.close()
        if self._worker is not None and self._worker.is_alive():
            self._worker.join(2)
            if self._worker.is_alive():
                raise RuntimeError("PCI serial check did not stop")
