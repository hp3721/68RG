"""Connect a private QEMU chardev to a counter, with no physical endpoint."""
from __future__ import annotations

import json
from pathlib import Path
import re
import socket

from .uartmid_peer import UartMidTxDecoder, _FCS_TABLE


# This model represents a single cold start on the private 5aee socketpair.
# There is no arbitrary-message API, device path, TCP target or file input.
# A14 UARTMID: queue zero from route bits 6..4. QNX PRCM Initial -> PreStart
# matches event ID alone. All eight boot parameters remain clear. No
# captured MCU defaults are available. This is a virtual input, not an
# observed car message, a boot-state file, or a substitute for SlaveController.
def _cold_start(*, ack: bool = False, accessory: bool = False) -> bytes:
    if ack and accessory:
        raise ValueError("two distinct virtual controller events")
    if accessory:
        # A14 exfm 0xd250 reads ACC_ON from bit 2 of the second parameter.
        # This models a parked head unit with accessory power in QEMU only.
        body = bytes((0xff, 3, 1 << 4, 0x21, 0, 4)) + bytes(6)
    else:
        body = bytes((0xff, 3, 1 << 4, 0x23 if ack else 0x20)) + bytes(8)
    check = 0xffff
    for octet in body:
        check = (check >> 8) ^ _FCS_TABLE[(check ^ octet) & 255]
    content = body + (check ^ 0xffff).to_bytes(2, "little")
    escaped = content.replace(b"\x7d", b"\x7d\x5d").replace(b"\x7e", b"\x7d\x5e")
    return b"\x7e" + escaped + b"\x7e"


_READY = frozenset((
    b"/dev/ser2", b"/dev/uart0", b"/dev/shmem/exfm_shm_001",
    b"/dev/sem/exfm/sem_shmem_get", b"/dev/sem/exfm/sem_shmem_op",
    b"/tmp/PRCM_SYSTEM_REBOOT_CHECKED",
))
# Older helpers only knew about the reboot check. The dedicated observer
# also checks the stock event-loop queue. Don't combine snapshots from
# different observers or count a failed stat as a readiness event.
_POWER_READY = _READY | {b"/dev/mqueue/prcm_mq"}
_PATH = re.compile(rb"(?:# )?GR86_TRACE_(POWER_|RX_)?PATH t=[0-9]+ errno=([0-9]+) (/[^\s]+)")
_WAITING = re.compile(rb"(?:# )?GR86_TRACE_RX_WAITING t=([0-9]{1,10})")


class QemuUartMid:
    """The child gets exactly one connected Unix descriptor. No listener."""

    def __init__(self, run: Path, cold_start: bool = False, acknowledge: bool = False,
                 accessory_power: bool = False, model_rtc: bool = False):
        if model_rtc and not cold_start:
            raise ValueError("the RTC is restricted to the private cold-start peer")
        if accessory_power and not acknowledge:
            raise ValueError("accessory power requires the virtual boot handshake")
        if acknowledge and not cold_start:
            raise ValueError("a virtual acknowledgment requires a cold start")
        self.rx, self.child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.rx.setblocking(False)
        self.decoder = UartMidTxDecoder()
        self.report = run / "uartmid-counts.json"
        self.enabled = cold_start
        self.acknowledge = acknowledge
        self.accessory_power = accessory_power
        self.model_rtc = model_rtc
        self.rtc_attempted = self.rtc_sent = False
        self.accessory_attempted = self.accessory_sent = False
        self.ack_attempted = self.ack_sent = False
        self.ready: set[bytes] = set()
        self.power_observer = False
        self.receiver_observer = False
        self.receiver_waiting = False
        self.last_waiting = -1
        self.requests = 0
        self.confirmed = False
        self.observed_events: set[str] = set()
        self.service_seen = False
        self.partial = b""
        self.attempted = self.sent = False

    def observe_console(self, data: bytes) -> None:
        if not self.enabled or self.confirmed or self.service_seen:
            return
        *lines, tail = (self.partial + data).split(b"\n")
        self.partial = tail if len(tail) <= 200 else b"!"
        for line in lines:
            line = line.rstrip(b"\r")
            if b"SlaveController status=pid" in line and b"GR86_TRACE_SLM" in line:
                self.service_seen = True
                return
            event = _PATH.fullmatch(line)
            waiting = _WAITING.fullmatch(line)
            if self.attempted and (not waiting or not self.receiver_observer):
                continue
            if event:
                if event[1] and not self.power_observer:
                    self.ready.clear()
                    self.power_observer = True
                    self.receiver_observer = event[1] == b"RX_"
                if (bool(event[1]) != self.power_observer or
                        (event[1] == b"RX_") != self.receiver_observer):
                    continue
                if event[3] not in (_POWER_READY if self.power_observer else _READY):
                    continue
                if event[2] == b"0":
                    self.ready.add(event[3])
                else:
                    self.ready.discard(event[3])
                # The stock UARTMID driver attaches its channels together and
                # queues incoming frames even before the TMM reader opens.
                # Its RTC wait is independent of the power-controller wait.
                if (self.model_rtc and not self.rtc_attempted and self.receiver_observer
                        and {b"/dev/ser2", b"/dev/uart0"} <= self.ready):
                    from .uartmid_clock import rtc_frame
                    self.rtc_attempted = True
                    try:
                        frame = rtc_frame()
                        self.rtc_sent = self.rx.send(frame) == len(frame)
                    except (OSError, ValueError):
                        self.rtc_sent = False
                    print(f"GR86_VIRTUAL_RTC_WRITTEN={int(self.rtc_sent)}", flush=True)
            elif self.receiver_observer and line in (b"GR86_TRACE_RX_READY=1", b"# GR86_TRACE_RX_READY=1"):
                self.receiver_waiting = self.ready == _POWER_READY
            elif self.receiver_observer and waiting:
                # Stand-in controller policy, not a measured vehicle cadence.
                # Each fresh guest observation is separated by >=1 guest
                # second, outside EXFM's <=100 ms duplicate suppression.
                tick = int(waiting[1])
                if tick <= self.last_waiting or self.ready != _POWER_READY:
                    continue
                self.receiver_waiting = True
                self.last_waiting = tick
            else:
                continue
            required = _POWER_READY if self.power_observer else _READY
            if self.ready == required and (not self.receiver_observer or self.receiver_waiting):
                self.attempted = True
                msg = _cold_start()
                try:
                    written = self.rx.send(msg) == len(msg)
                except OSError:
                    written = False
                self.sent |= written
                self.requests += int(written)
                print(f"GR86_VIRTUAL_COLD_START_WRITTEN={int(written)} count={self.requests}", flush=True)
                return

    def backend(self) -> str:
        return f"socket,id=gr86_uart_sink,fd={self.child.fileno()},server=off"

    def write(self, chunk: bytes) -> None:
        before = self.decoder.snapshot()
        self.decoder.feed(chunk)
        after = self.decoder.snapshot()
        if after["exfm_tx"] != before["exfm_tx"]:
            for event in self.decoder.event_counts():
                if event not in self.observed_events:
                    self.observed_events.add(event)
                    print(f"GR86_EXFM_TX_EVENT={event} after_controller_write={int(self.sent)}", flush=True)
        if self.sent and after["neutral_boot_confirmation"] > before["neutral_boot_confirmation"]:
            self.confirmed = True
        if self.accessory_power and self.confirmed and not self.accessory_attempted:
            self.accessory_attempted = True
            msg = _cold_start(accessory=True)
            try:
                self.accessory_sent = self.rx.send(msg) == len(msg)
            except OSError:
                self.accessory_sent = False
            print(f"GR86_VIRTUAL_ACC_ON_WRITTEN={int(self.accessory_sent)}", flush=True)
        # The original diagnostic acknowledged BOOT_CONF immediately. In
        # the accessory model, peer EXFM opens its response wait only when
        # sending BootInfo (0xbf18, 0xbfaf). Reply to that request instead.
        requested = after["boot_info_candidate"] > before["boot_info_candidate"]
        if (self.acknowledge and self.confirmed and not self.ack_attempted
                and (not self.accessory_power or requested)):
            self.ack_attempted = True
            msg = _cold_start(ack=True)
            try:
                self.ack_sent = self.rx.send(msg) == len(msg)
            except OSError:
                self.ack_sent = False
            print(f"GR86_VIRTUAL_BOOT_ACK_WRITTEN={int(self.ack_sent)}", flush=True)

    def flush(self) -> None:
        pass  # No raw buffers or files to flush.

    def finish(self) -> None:
        self.child.close()
        try:
            while True:
                try:
                    chunk = self.rx.recv(65536)
                except (BlockingIOError, ConnectionResetError):
                    break
                if not chunk:
                    break
                self.decoder.feed(chunk)
        finally:
            self.rx.close()
        counts = self.decoder.finish()
        counts["exfm_12_event_counts"] = self.decoder.event_counts()
        counts.update(virtual_cold_start_enabled=self.enabled,
                      virtual_event_queue_observer=self.power_observer,
                      virtual_receiver_observer=self.receiver_observer,
                      virtual_receiver_waiting=self.receiver_waiting,
                      virtual_rtc_enabled=self.model_rtc,
                      virtual_rtc_attempted=self.rtc_attempted,
                      virtual_rtc_written=self.rtc_sent,
                      virtual_cold_start_writes=self.requests,
                      virtual_confirmation_received=self.confirmed,
                      virtual_accessory_enabled=self.accessory_power,
                      virtual_accessory_written=self.accessory_sent,
                      virtual_cold_start_prerequisites=len(self.ready),
                      virtual_cold_start_attempted=self.attempted,
                      virtual_cold_start_written=self.sent,
                      virtual_ack_enabled=self.acknowledge,
                      virtual_ack_attempted=self.ack_attempted,
                      virtual_ack_written=self.ack_sent)
        self.report.write_text(json.dumps(counts, indent=2, sort_keys=True) + "\n",
                               encoding="ascii")
