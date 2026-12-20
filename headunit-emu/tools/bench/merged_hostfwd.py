"""Offline Windows loopback OPTIONS check for one stock A14 merged guest.

Starts no phone, access point or signer. QEMU binds only WSL loopback:17081.
"""
import json
import importlib.util
import re
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PORT = 17081
BRIDGE_PORT = 17082
REQUEST = b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n"
STOP_OWNED = r"""
import os, pathlib, signal, sys, time
pidfile, initrd, profile = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
if not pidfile.is_file():
    print("NO_PIDFILE")
    sys.exit(0)
pid = int(pidfile.read_text().strip())
def owned():
    try:
        words = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except FileNotFoundError:
        return False
    return (words[0].endswith(b"qemu-system-x86_64") and
            b"-initrd" in words and words[words.index(b"-initrd")+1] == initrd.encode() and
            any(b"hostfwd=tcp:127.0.0.1:17081-192.0.2.1:7000" in w for w in words) and
            any(b"Linux_rfs.img" in w and b"readonly=on" in w for w in words) and
            b"-append" in words and (b"-- " + profile.encode()) in words[words.index(b"-append")+1])
if not owned():
    print("PID_NOT_OWNED_OR_EXITED")
    sys.exit(0)
os.kill(pid, signal.SIGTERM)
for _ in range(30):
    if not owned():
        print("TERMINATED_OWNED_QEMU")
        sys.exit(0)
    time.sleep(0.1)
if owned():
    os.kill(pid, signal.SIGKILL)
    print("KILLED_OWNED_QEMU")
"""
STOP_SIGNER = r"""
import os, pathlib, re, signal, sys, time
base = pathlib.Path(sys.argv[1])
pidfile, pathfile = base / "signer.pid", base / "signer.path"
if not pidfile.is_file() or not pathfile.is_file():
    print("NO_SIGNER_RECORD")
    sys.exit(0)
path = pathfile.read_text().strip()
if not re.fullmatch(r"/tmp/gr86-merged-live\.[A-Za-z0-9]+/signer\.sock", path):
    sys.exit("Unexpected signer socket path")
pid = int(pidfile.read_text().strip())
def owned():
    try:
        words = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except FileNotFoundError:
        return False
    return (any(w.endswith(b"tools/bench/local_pair_socket.py") for w in words) and
            path.encode() in words and b"--broker" in words)
if owned():
    os.kill(pid, signal.SIGTERM)
    for _ in range(30):
        if not owned():
            break
        time.sleep(0.1)
    if owned():
        os.kill(pid, signal.SIGKILL)
        print("KILLED_OWNED_SIGNER")
    else:
        print("TERMINATED_OWNED_SIGNER")
else:
    print("SIGNER_EXITED")
socket = pathlib.Path(path)
socket.unlink(missing_ok=True)
try:
    socket.parent.rmdir()
except FileNotFoundError:
    pass
"""
STOP_SIGNER_TCP = r"""
import os, pathlib, signal, socket, sys, time
base = pathlib.Path(sys.argv[1])
pidfile, portfile = base / "signer.pid", base / "signer.port"
if pidfile.is_file() and portfile.is_file():
    port = int(portfile.read_text().strip())
    if port != 19702:
        sys.exit("Unexpected signer TCP port")
    pid = int(pidfile.read_text().strip())
    try:
        words = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except FileNotFoundError:
        words = []
    owned = (any(w.endswith(b"tools/bench/local_pair_tcp.py") for w in words) and
             b"--live-owner-key" in words and b"--port-file" in words and
             str(portfile).encode() in words)
    if owned:
        os.kill(pid, signal.SIGTERM)
        for _ in range(30):
            try:
                current = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
            except FileNotFoundError:
                break
            if current != words:
                break
            time.sleep(0.1)
        else:
            os.kill(pid, signal.SIGKILL)
with socket.socket() as probe:
    probe.settimeout(1)
    if probe.connect_ex(("127.0.0.1", 19702)) == 0:
        sys.exit("Signer TCP listener remained")
print("OWNED_TCP_SIGNER_CLOSED")
"""
STOP_CONTROLLER = r"""
import os, pathlib, re, signal, socket, sys, time
base = pathlib.Path(sys.argv[1])
pidfile, portfile, pathfile = base / "http.pid", base / "http.port", base / "controller.path"
if pidfile.is_file():
    pid = int(pidfile.read_text().strip())
    try:
        words = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except FileNotFoundError:
        words = []
    owned = (any(w.endswith(b"tools/bench/controller_http_fixture.py") for w in words) and
             str(portfile).encode() in words and str(base / "http.json").encode() in words)
    if owned:
        os.kill(pid, signal.SIGTERM)
        for _ in range(30):
            try:
                current = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
            except FileNotFoundError:
                break
            if current != words:
                break
            time.sleep(0.1)
        else:
            os.kill(pid, signal.SIGKILL)
injector_pidfile = base / "injector.pid"
if injector_pidfile.is_file() and pathfile.is_file():
    injector_pid = int(injector_pidfile.read_text().strip())
    controller_socket = pathfile.read_text().strip()
    try:
        injector_words = pathlib.Path(f"/proc/{injector_pid}/cmdline").read_bytes().split(b"\0")
    except FileNotFoundError:
        injector_words = []
    if (any(w.endswith(b"tools/bench/inject_controller.py") for w in injector_words) and
            controller_socket.encode() in injector_words and
            str(base / "http.json").encode() in injector_words):
        os.kill(injector_pid, signal.SIGTERM)
if pathfile.is_file():
    path = pathfile.read_text().strip()
    if not re.fullmatch(r"/tmp/gr86-merged\.[A-Za-z0-9]+/controller\.sock", path):
        sys.exit("Unexpected controller socket path")
    sock = pathlib.Path(path)
    sock.unlink(missing_ok=True)
    pathlib.Path(path).with_name("phone.sock").unlink(missing_ok=True)
    try:
        sock.parent.rmdir()
    except FileNotFoundError:
        pass
if portfile.is_file():
    port = int(portfile.read_text().strip())
    with socket.socket() as test:
        test.settimeout(1)
        if test.connect_ex(("127.0.0.1", port)) == 0:
            sys.exit("Controller HTTP fixture still listening")
print("CONTROLLER_FIXTURE_AND_SOCKET_CLOSED")
"""

STOP_FIXED_PAIR = r"""
import os, pathlib, signal, socket, sys, time
base = pathlib.Path(sys.argv[1])
pidfile, portfile = base / "pair.pid", base / "pair.port"
if pidfile.is_file():
    pid = int(pidfile.read_text().strip())
    try:
        words = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except FileNotFoundError:
        words = []
    owned = (any(w.endswith(b"tools/bench/fixed_pair_tcp.py") for w in words) and
             str(portfile).encode() in words and str(base / "pair.json").encode() in words)
    if owned:
        os.kill(pid, signal.SIGTERM)
        for _ in range(30):
            try:
                current = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
            except FileNotFoundError:
                break
            if current != words:
                break
            time.sleep(0.1)
        else:
            os.kill(pid, signal.SIGKILL)
if portfile.is_file():
    port = int(portfile.read_text().strip())
    with socket.socket() as test:
        test.settimeout(1)
        if test.connect_ex(("127.0.0.1", port)) == 0:
            sys.exit("Fixed pair fixture still listening")
print("FIXED_PAIR_FIXTURE_CLOSED")
"""


def free_port(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", port))


def probe_once(port):
    with socket.create_connection(("127.0.0.1", port), timeout=1.5) as sock:
        sock.settimeout(7)
        sock.sendall(REQUEST)
        response = bytearray()
        while b"\r\n\r\n" not in response and len(response) < 8192:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response.extend(chunk)
        head = bytes(response).split(b"\r\n\r\n", 1)[0]
        rows = head.split(b"\r\n")
        if not rows or rows[0] != b"RTSP/1.0 200 OK":
            raise RuntimeError(f"Stock receiver did not return RTSP 200: {head[:256]!r}")
        headers = {}
        for row in rows[1:]:
            key, sep, value = row.partition(b":")
            if not sep:
                raise RuntimeError("Malformed RTSP response header")
            headers[key.lower()] = value.strip()
        if headers.get(b"cseq") != b"1" or \
                headers.get(b"server") != b"AirTunes/280.33.12.1" or \
                b"OPTIONS" not in headers.get(b"public", b""):
            raise RuntimeError("Stock receiver RTSP headers did not match")
        return {"status": 200, "cseq": 1,
                "server": headers[b"server"].decode("ascii"),
                "public_options": True}


def closed_after_exit(port):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                time.sleep(0.2)
        except OSError:
            return True
    return False


def stop_owned_guest(directory, profile="merged-offline"):
    if directory is None:
        return
    relative = directory.relative_to(ROOT).as_posix()
    result = subprocess.run(
        ["wsl.exe", "-d", "Ubuntu", "--exec", "python3", "-c", STOP_OWNED,
         f"{relative}/qemu.pid", f"{relative}/init.cpio", profile], cwd=ROOT,
        text=True, capture_output=True, timeout=18)
    if result.returncode:
        raise RuntimeError(f"Could not stop owned QEMU: {result.stderr.strip()}")
    print(f"GR86 exact QEMU cleanup: {result.stdout.strip()}")


def stop_owned_live_signer(directory):
    if directory is None:
        return
    relative = directory.relative_to(ROOT).as_posix()
    result = subprocess.run(
        ["wsl.exe", "-d", "Ubuntu", "--exec", "python3", "-c", STOP_SIGNER,
         relative], cwd=ROOT, text=True, capture_output=True, timeout=18)
    if result.returncode:
        raise RuntimeError(f"Could not stop owned signer: {result.stderr.strip()}")
    print(f"GR86 exact signer cleanup: {result.stdout.strip()}")


def stop_owned_live_tcp_signer(directory):
    if directory is None:
        return
    relative = directory.relative_to(ROOT).as_posix()
    result = subprocess.run(
        ["wsl.exe", "-d", "Ubuntu", "--exec", "python3", "-c", STOP_SIGNER_TCP,
         relative], cwd=ROOT, text=True, capture_output=True, timeout=18)
    if result.returncode:
        raise RuntimeError(f"TCP signer cleanup failed: {result.stderr.strip()}")
    print(f"GR86 exact TCP signer cleanup: {result.stdout.strip()}")


def stop_owned_controller_fixture(directory):
    if directory is None:
        return
    relative = directory.relative_to(ROOT).as_posix()
    result = subprocess.run(
        ["wsl.exe", "-d", "Ubuntu", "--exec", "python3", "-c", STOP_CONTROLLER,
         relative], cwd=ROOT, text=True, capture_output=True, timeout=18)
    if result.returncode:
        raise RuntimeError(f"Controller fixture cleanup failed: {result.stderr.strip()}")
    print(f"GR86 controller cleanup: {result.stdout.strip()}")


def stop_owned_fixed_pair_fixture(directory):
    if directory is None:
        return
    relative = directory.relative_to(ROOT).as_posix()
    result = subprocess.run(
        ["wsl.exe", "-d", "Ubuntu", "--exec", "python3", "-c", STOP_FIXED_PAIR,
         relative], cwd=ROOT, text=True, capture_output=True, timeout=18)
    if result.returncode:
        raise RuntimeError(f"Fixed pair fixture cleanup failed: {result.stderr.strip()}")
    print(f"GR86 fixed pair cleanup: {result.stdout.strip()}")


def start_bridge():
    process = subprocess.Popen(
        [sys.executable, "-B", "tools/ap_bridge/bridge.py", "--listen",
         f"127.0.0.1:{BRIDGE_PORT}", "--upstream", f"127.0.0.1:{PORT}",
         "--duration", "120", "--max-clients", "1"], cwd=ROOT,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace", bufsize=1)
    ready = threading.Event()

    def drain():
        for line in process.stdout:
            print(line, end="")
            if line.startswith(f"READY 127.0.0.1:{BRIDGE_PORT} -> 127.0.0.1:{PORT}"):
                ready.set()

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    if not ready.wait(8) or process.poll() is not None:
        process.kill()
        process.wait()
        reader.join(timeout=3)
        raise RuntimeError("Loopback TCP bridge did not start")
    return process, reader


def saved_fixture_proof(directory, gateway=False):
    source = ROOT / "tools/ap_bridge/prove_qemu_filter.py"
    spec = importlib.util.spec_from_file_location("gr86_filter_proof", source)
    if spec is None or spec.loader is None:
        raise RuntimeError("Saved controller proof source unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    frame = module.fixture_frame(gateway=gateway)
    capture = directory / "controller.pcap"
    wire = capture.read_bytes()
    log = (directory / "merged.log").read_text(encoding="utf-8", errors="replace")
    http = json.loads((directory / "http.json").read_text(encoding="utf-8"))
    proof = {
        "saved_frame_exact_in_pcap": module.pcap_contains(capture, frame),
        "stock_mdnsd_recvmsg": any("GR86Fixture" in line and "recvmsg(" in line
                                   for line in log.splitlines()),
        "factory_controller_added": "Adding CarPlayController 'GR86Fixture'" in log,
        "factory_controller_connecting": "Connecting The CarPlay Session On GR86Fixture" in log,
        "factory_get_on_wire": b"GET /ctrl-int/1/connect HTTP/1.1\r\n" in wire,
        "http_200_on_wire": b"HTTP/1.1 200 OK\r\n" in wire,
        "http_result": http,
    }
    if not all((proof["saved_frame_exact_in_pcap"], proof["stock_mdnsd_recvmsg"],
                proof["factory_controller_added"], proof["factory_controller_connecting"],
                proof["factory_get_on_wire"], proof["http_200_on_wire"],
                http.get("request_line") == "GET /ctrl-int/1/connect HTTP/1.1",
                http.get("response_status") == 200)):
        raise RuntimeError(f"Merged controller evidence incomplete: {proof}")
    return proof


def main():
    if sys.argv[1:] not in ([], ["--via-bridge"], ["--teardown-smoke"],
                            ["--live-idle"], ["--live-idle-abort"],
                            ["--controller-route"], ["--converged-idle"],
                            ["--network-signer-idle"],
                            ["--factor-tty2"], ["--factor-preload"]):
        raise ValueError("Unknown offline merged hostfwd profile")
    via_bridge = sys.argv[1:] == ["--via-bridge"]
    teardown_smoke = sys.argv[1:] in (["--teardown-smoke"], ["--live-idle-abort"])
    live_idle = sys.argv[1:] in (["--live-idle"], ["--live-idle-abort"])
    converged_idle = sys.argv[1:] == ["--converged-idle"]
    network_signer_idle = sys.argv[1:] == ["--network-signer-idle"]
    factor_tty2 = sys.argv[1:] == ["--factor-tty2"]
    factor_preload = sys.argv[1:] == ["--factor-preload"]
    controller_route = sys.argv[1:] in (["--controller-route"], ["--converged-idle"],
                                       ["--network-signer-idle"],
                                       ["--factor-tty2"], ["--factor-preload"])
    free_port(PORT)
    if via_bridge:
        free_port(BRIDGE_PORT)
    process = subprocess.Popen(
        ["wsl.exe", "-d", "Ubuntu", "--exec", "sh", "tools/bench/run.sh",
         "--merged-converged-idle" if converged_idle else
         "--merged-network-signer-idle" if network_signer_idle else
         "--merged-controller-tty2" if factor_tty2 else
         "--merged-controller-preload" if factor_preload else
         "--merged-controller-route" if controller_route else
         "--merged-live-hostfwd-idle" if live_idle else "--merged-hostfwd"],
        cwd=ROOT, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        encoding="utf-8", errors="replace", bufsize=1)
    directory = []
    ready = threading.Event()

    def drain():
        for line in process.stdout:
            print(line, end="")
            match = re.fullmatch(r"Results in (tmp/bench\.[A-Za-z0-9]+)\n", line)
            if match:
                directory.append(ROOT / match.group(1))
                ready.set()

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    bridge = None
    bridge_reader = None
    injector = None
    completed = False
    try:
        if not ready.wait(55) or not directory:
            raise RuntimeError("Merged guest did not finish its build")
        until = time.monotonic() + 115
        log_path = directory[0] / "merged.log"
        if controller_route:
            inlet_file = directory[0] / "controller.path"
            while time.monotonic() < until and process.poll() is None:
                try:
                    if inlet_file.is_file() and "_carplay-ctrl._tcp" in log_path.read_text(
                            encoding="utf-8", errors="replace"):
                        break
                except FileNotFoundError:
                    pass
                time.sleep(0.5)
            else:
                raise RuntimeError("Stock controller browse or QEMU inlet not ready")
            inlet = inlet_file.read_text(encoding="ascii").strip()
            injector = subprocess.Popen(
                ["wsl.exe", "-d", "Ubuntu", "--exec", "python3", "-B",
                 "tools/bench/inject_controller.py", inlet,
                 f"{directory[0].relative_to(ROOT).as_posix()}/http.json"] +
                (["--gateway"] if network_signer_idle else []), cwd=ROOT,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True)
            injected_line = injector.stdout.readline().strip()
            if "saved controller frame injected" not in injected_line:
                raise RuntimeError("Saved controller injection did not start")
            print(injected_line)
        while time.monotonic() < until and process.poll() is None:
            try:
                if "GR86 hostfwd receiver ready tcp7000=1" in log_path.read_text(
                        encoding="utf-8", errors="replace"):
                    break
            except FileNotFoundError:
                pass
            time.sleep(0.5)
        else:
            raise RuntimeError("Stock receiver did not report TCP 7000 ready")
        if teardown_smoke:
            raise RuntimeError("Intentional teardown smoke after owned QEMU readiness")
        if via_bridge:
            bridge, bridge_reader = start_bridge()
        proof = probe_once(BRIDGE_PORT if via_bridge else PORT)
        if controller_route:
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline and process.poll() is None and not (
                    directory[0] / "http.json").is_file():
                time.sleep(0.5)
            if not (directory[0] / "http.json").is_file():
                raise RuntimeError("Stock factory controller GET received no HTTP fixture reply")
            if injector.wait(timeout=10):
                raise RuntimeError(f"Saved controller injector failed: {injector.stderr.read()[-500:]}")
        if process.wait(timeout=125):
            raise RuntimeError("Merged A14 guest failed")
        reader.join(timeout=3)
        if not closed_after_exit(PORT):
            raise RuntimeError("Loopback forward remained open after QEMU exit")
        if bridge is not None:
            bridge.terminate()
            bridge.wait(timeout=8)
            bridge_reader.join(timeout=3)
            if not closed_after_exit(BRIDGE_PORT):
                raise RuntimeError("Loopback bridge remained open after exit")
        if controller_route:
            proof.update(saved_fixture_proof(directory[0], gateway=network_signer_idle))
            if converged_idle:
                log = (directory[0] / "merged.log").read_text(encoding="utf-8", errors="replace")
                if "GR86 merged signer ttyS2=1 preload=1 auth_device_opens=0" not in log:
                    raise RuntimeError("Merged signer-ready inventory missing")
                proof.update({"serial_client_attached": True, "serial_frames": 0,
                              "signer_socket": True, "guest_preload": True,
                              "auth_device_opens": 0})
            stop_owned_controller_fixture(directory[0])
        if network_signer_idle:
            log = (directory[0] / "merged.log").read_text(encoding="utf-8", errors="replace")
            pair = json.loads((directory[0] / "pair.json").read_text(encoding="utf-8"))
            if ("GR86 fixed pair TCP probe passed" not in log or
                    "GR86 merged signer tcp=1 preload=1 stock_auth_device_opens=0" not in log or
                    pair != {"certificate_requests": 1, "signature_requests": 2,
                             "distinct_challenges": 2, "fixed_payload_only": True}):
                raise RuntimeError("Fixed pair TCP transport proof incomplete")
            proof.update({"fixed_pair_framing": pair, "guest_preload": True,
                          "stock_auth_device_opens": 0, "signer_serial_configured": False})
            stop_owned_fixed_pair_fixture(directory[0])
        proof.update({"profile": "merged-converged-idle" if converged_idle else
                      "merged-network-signer-idle" if network_signer_idle else
                      "merged-controller-tty2" if factor_tty2 else
                      "merged-controller-preload" if factor_preload else
                      "merged-controller-route" if controller_route else
                      "merged-live-hostfwd-idle" if live_idle else "merged-hostfwd",
                      "windows_loopback_port": PORT,
                      "forward_closed_after_exit": True, "phone": False,
                      "physical_ap": False, "signer": False,
                      "signer_serial_configured": factor_tty2 or converged_idle,
                      "guest_preload_configured": factor_preload or converged_idle or network_signer_idle,
                      "via_loopback_bridge": via_bridge,
                      "bridge_port": BRIDGE_PORT if via_bridge else None,
                      "bridge_closed_after_exit": True if via_bridge else None})
        output = directory[0] / ("merged-converged-idle.json" if converged_idle else
                                 "merged-network-signer-idle.json" if network_signer_idle else
                                 "merged-controller-tty2.json" if factor_tty2 else
                                 "merged-controller-preload.json" if factor_preload else
                                 "merged-controller-route.json" if controller_route else
                                 "hostfwd-two-hop.json" if via_bridge else
                                 "live-hostfwd-idle.json" if live_idle else "hostfwd-windows.json")
        output.write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
        print(f"GR86 merged hostfwd OPTIONS passed; evidence in {output}")
        completed = True
    finally:
        if bridge is not None and bridge.poll() is None:
            bridge.terminate()
            try:
                bridge.wait(timeout=8)
            except subprocess.TimeoutExpired:
                bridge.kill()
                bridge.wait()
        if bridge_reader is not None:
            bridge_reader.join(timeout=3)
        cleanup_error = None
        if not completed:
            try:
                stop_owned_guest(directory[0] if directory else None,
                                 "merged-signer-ready" if live_idle or converged_idle else "merged-offline")
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                cleanup_error = error
        if process.poll() is None:
            try:
                process.wait(timeout=8 if not completed else 2)
            except subprocess.TimeoutExpired:
                process.kill()
        process.wait()
        reader.join(timeout=3)
        if controller_route and directory:
            stop_owned_controller_fixture(directory[0])
        if network_signer_idle and directory:
            stop_owned_fixed_pair_fixture(directory[0])
        if injector is not None:
            try:
                injector.wait(timeout=4)
            except subprocess.TimeoutExpired:
                injector.kill()
                injector.wait()
        if bridge is not None and not closed_after_exit(BRIDGE_PORT):
            raise RuntimeError("Loopback bridge listener remained after cleanup")
        if not completed and not closed_after_exit(PORT):
            raise RuntimeError("Owned QEMU listener remained after cleanup")
        if cleanup_error is not None:
            raise cleanup_error


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"GR86 merged hostfwd check failed: {error}", file=sys.stderr)
        sys.exit(1)
