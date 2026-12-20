"""Loopback only. Exercise the paired receiver with the production DNS encoder.

Use a dedicated headless boot because A14 may consume its first controller
event even when the connection fails. This never browses, publishes or
claims an AP, and cannot accept an external session.
"""
from __future__ import annotations

import json
import socket
import threading
import time

from a14_controller_check import http, options_ok, read_header, transport
from a14_controller_exchange import exchange
from a14_loopback_owner import require_peer
from a14_media_ports import MEDIA_PORTS
from a14_paired_receiver import PairedReceiver, _retire
from a14_projection_link import GUEST, HOST
from a14_receiver_info import read_receiver_info
from controller_answer import ControllerRecord, MeasuredAlias, OwnerBinding, encode_answer


def announcement():
    """Same fixture data as tools/bench/controller.py, encoded on the real path."""
    now = time.monotonic()
    identity = "02:00:00:00:00:11"
    binding = OwnerBinding(1, 1, 1, 1, "198.51.100.1", 1, GUEST, HOST, identity)
    record = ControllerRecord("GR86Fixture._carplay-ctrl._tcp.local", "fixture.local",
                              49152, 0, 0, (b"id=02:00:00:00:00:11", b"srcvers=280.33.12.1"),
                              identity, "198.51.100.2", 1, 1, now + 120)
    alias = MeasuredAlias(record.target, record.ipv4, record.port, "192.0.2.11", 19701,
                          1, now, "loopback")
    return encode_answer(record, binding, alias, now=now)


class _LocalLifetime:
    """Only supplies cancellation for the writer during the local check."""

    def __init__(self, stop):
        self.stopped = stop
        self._cleanup = None

    def require_current(self):
        if self.stopped.is_set():
            raise RuntimeError("check ended")

    def add_cleanup(self, close):
        self.require_current()
        self._cleanup = close

    def revoke(self):
        self.stopped.set()

    def close(self):
        self.revoke()
        if self._cleanup is not None:
            self._cleanup()
        return True


class ReceiverCheck(PairedReceiver):
    def __init__(self, run):
        super().__init__(run)
        self._path = run / "receiver-check.json"
        self._pending = False
        self._test = self._peer = self._guest = self._local = self._probe = None
        self._status = dict(scope="loopback", ready=False, options="unknown", info="unknown",
                            announcement=0, get=0, http=None, state="waiting",
                            guest_exchange="unknown")

    def project(self, *_args, **_kwargs):
        raise RuntimeError("separate boot required for an approved session")

    def _set(self, **values):
        self._status.update(values)
        self._flush_status()

    def _flush_status(self):
        # Windows readers can deny a rename even after the guest has
        # consumed its single controller announcement. Keep the latest
        # state in memory and never retry or abort the wire exchange
        # because a diagnostic snapshot could not be published.
        temp = self._path.with_suffix(".tmp")
        try:
            temp.write_text(json.dumps(self._status, sort_keys=True) + "\n", encoding="ascii")
            temp.replace(self._path)
        except OSError:
            self._pending = True
        else:
            self._pending = False

    def connect(self, linux, docker, until):
        super().connect(linux, docker, until)
        self._test = threading.Thread(target=self._run, name="local-receiver", daemon=True)
        self._test.start()

    def _local_http(self):
        try:
            header = read_header(self._peer)
            if not header or header[0] + b"\r\n" != http.REQUEST or self._stop.is_set():
                return
            self._peer.sendall(http.RESPONSE)
            self._peer.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def _probe_receiver(self, lifetime):
        (local,) = (local for local, remote in MEDIA_PORTS if remote == 7000)
        for operation in ("options", "info"):
            lifetime.require_current()
            with socket.create_connection(("127.0.0.1", local), timeout=10) as stream:
                self._probe = stream
                try:
                    # A successful loopback connect alone cannot identify this boot.
                    # OPTIONS and /info use separate connections to the guest.
                    require_peer(stream, self._linux)
                    lifetime.require_current()
                    if operation == "options":
                        stream.sendall(transport.OPTIONS)
                        ok = options_ok(read_header(stream))
                        self._set(options="ok" if ok else "unexpected")
                        if not ok:
                            raise RuntimeError("no receiver")
                    else:
                        info = read_receiver_info(stream)
                        # Keep only normalized capability counts and display dimensions.
                        self._set(**{key: info[key] for key in (
                            "info", "info_status", "info_cseq", "info_displays", "info_width",
                            "info_height", "info_audio_formats", "info_audio_latencies") if key in info})
                        if info["info"] != "ok":
                            raise RuntimeError("no receiver info")
                finally:
                    self._probe = None

    def _guest_reply_seen(self, lifetime, network, deadline):
        """Corroborate the completed relay with the same boot's passive link witness."""
        relay = (self._status["announcement"], self._status["get"], self._status["http"])
        if any(type(value) is not int for value in relay) or relay != (1, 1, 200):
            return False
        # BootFeed observes frames on a separate thread. Its JSON snapshots are
        # sampled, so read the existing witness under the original exchange
        # deadline. No second probe or separate grace period.

        def current():
            lifetime.require_current()
            return (self._owner is lifetime and time.monotonic() < deadline
                    and self.network_for(self._linux) == network
                    and self._owner is lifetime and not self._stop.is_set()
                    and time.monotonic() < deadline)

        while current():
            sample = self.witness.snapshot()
            if (not isinstance(sample, dict)
                    or any(type(sample.get(k)) is not int for k in
                           ("witness_armed", "witness_get", "witness_ambiguous"))
                    or sample["witness_armed"] != 1 or sample["witness_ambiguous"] != 0
                    or sample["witness_get"] not in (0, 1) or "witness_status" not in sample):
                return False
            status = sample.get("witness_status")
            if status is not None:
                return sample["witness_get"] == 1 and type(status) is int and status == 200 and current()
            remaining = deadline - time.monotonic()
            if remaining <= 0 or self._stop.wait(min(0.025, remaining)):
                break
        return False

    def _run(self):
        lifetime = _LocalLifetime(self._stop)
        try:
            self._set()
            inlet, self._guest = self.claim(lifetime, deadline=self._until)
            self._set(ready=True, state="preflight")
            self._probe_receiver(lifetime)
            self._local, self._peer = socket.socketpair()
            self._peer.settimeout(30)
            self._http_worker = threading.Thread(target=self._local_http, daemon=True)
            self._http_worker.start()
            network = self.network_for(self._linux)
            self.witness.arm()
            end = min(time.monotonic() + 30, self._until)
            inlet.send_controller(announcement(), deadline=end, check=lifetime.require_current)
            self._set(announcement=inlet.snapshot()["controller_writes"], state="exchanging")

            def progress(kind, status):
                if kind == "request":
                    self._set(get=1)
                elif kind == "header":
                    self._set(http=status)

            status = exchange(self._guest, self._local, lifetime.require_current,
                              deadline=end, observed=progress)
            self._set(state="replied" if status == 200 else "other_status")
            if status == 200:
                try:
                    witnessed = self._guest_reply_seen(lifetime, network, end)
                except (OSError, RuntimeError, ValueError):
                    # Withdrawal or a missed observation cannot undo the relay.
                    witnessed = False
                if witnessed:
                    self._set(guest_exchange="witnessed")
        except TimeoutError:
            self._set(state="timeout_unknown")
        except Exception:
            self._set(state="stopped_unknown" if self._stop.is_set() else "incomplete")
        finally:
            for stream in (self._peer, self._local, self._guest):
                _retire(stream)

    def close(self):
        self._stop.set()
        for field in ("_probe", "_peer", "_local", "_guest"):
            _retire(getattr(self, field, None))
        super().close()
        for name in ("_test", "_http_worker"):
            worker = getattr(self, name, None)
            if worker is not None:
                worker.join(3)
                if worker.is_alive():
                    raise RuntimeError("receiver check did not end")
        if getattr(self, "_pending", False):
            self._flush_status()
            if self._pending:
                print("GR86_PAIRED_RECEIVER report_unavailable=1", flush=True)
