"""One caller-authorized virtual HFP service-level connection, Bumble 0.0.236.

The caller owns the RFCOMM server, pairing, transport and link teardown.
Only fixed progress events leave this module. No call or audio path is provided.
"""

from __future__ import annotations

from collections.abc import Callable
import re

from bumble import core, hfp, rfcomm, sdp


def _configuration():
    indicator = hfp.AgIndicatorState
    return hfp.AgConfiguration(
        supported_ag_features=(),
        supported_ag_indicators=(
            indicator.service(), indicator.call(), indicator.callsetup(),
            indicator.callheld(), indicator.signal(), indicator.roam(), indicator.battchg(),
        ),
        supported_hf_indicators=(),
        supported_ag_call_hold_operations=(),
        supported_audio_codecs=(),
    )


def _record(handle, channel):
    record = hfp.make_ag_sdp_records(handle, channel, _configuration())
    element = sdp.DataElement
    # In 0.0.236 the AG helper also uses the AG service class (111F) in
    # the profile descriptor. The shared Hands-Free profile is 111E.
    for attribute in record:
        if attribute.id == sdp.SDP_BLUETOOTH_PROFILE_DESCRIPTOR_LIST_ATTRIBUTE_ID:
            attribute.value = element.sequence([element.sequence([
                element.uuid(core.BT_HANDSFREE_SERVICE),
                element.unsigned_integer_16(hfp.ProfileVersion.V1_8),
            ])])
    record.append(sdp.ServiceAttribute(
        sdp.SDP_BROWSE_GROUP_LIST_ATTRIBUTE_ID,
        element.sequence([element.uuid(sdp.SDP_PUBLIC_BROWSE_ROOT)]),
    ))
    record.append(sdp.ServiceAttribute(0x0301, element.unsigned_integer_8(0)))  # Network
    return sorted(record, key=lambda attribute: attribute.id)


class _Negotiation(hfp.AgProtocol):
    """Use Bumble's AG responses with a bounded SLC-only command set."""

    def __init__(self, dlc, gateway):
        self.gateway = gateway
        self.phase = 0
        self.discard = False
        # Assigning a Bumble DLC sink can synchronously drain queued frames.
        gateway._sink = self._read_at
        super().__init__(dlc, _configuration())

    def _check_remained_slc_commands(self):
        # Bumble 0.0.236 emits SLC complete from CIND? before CMER.
        # This fixture has no optional SLC features. Wait for reporting.
        pass

    def _read_at(self, data):
        # Bumble's general dispatcher logs command text and accepts call
        # actions. Restrict dispatch before any such parser or handler runs.
        if not self.gateway._current(self.dlc):
            return
        try:
            self._consume(data)
        except Exception:
            self.gateway._failed()

    def _consume(self, data):
        for byte in data:
            if byte == 13:
                line = self.read_buffer.upper()
                self.read_buffer.clear()
                if self.discard:
                    self.discard = False
                    self.send_error()
                elif line:
                    self._negotiate(line)
                if not self.gateway._current(self.dlc):
                    return
            elif not self.discard and (byte != 10 or self.read_buffer):
                self.read_buffer.append(byte)
                if (len(self.read_buffer) > 32 or
                        (len(self.read_buffer) == 3 and self.read_buffer.upper() != b'AT+')):
                    self.read_buffer.clear()
                    self.discard = True

    def _negotiate(self, line):
        features = re.fullmatch(rb'AT\+BRSF=([0-9]{1,5})', line)
        if self.phase < 4 and features and int(features[1]) <= 65535:
            self._on_brsf(features[1])
            self.phase = 1
        elif self.phase >= 1 and line == b'AT+CIND=?':
            self._on_cind_test()
            self.phase = max(self.phase, 2)
        elif self.phase >= 2 and line == b'AT+CIND?':
            self._on_cind_read()
            self.phase = max(self.phase, 3)
        elif self.phase >= 3 and re.fullmatch(rb'AT\+CMER=3,0?,0?,1(?:,0)?', line):
            self._on_cmer(b'3', b'0', b'0', b'1')
            if self.phase == 3:
                self.phase = 4
                self.gateway._complete(self.dlc)
        else:
            self.send_error()


class Gateway:
    """One registration and at most one DLC, used on the caller's event loop."""

    def __init__(self, device, server, *, authorize, report, handle, channel):
        if (server.device is not device or not callable(authorize) or not callable(report)
                or type(channel) is not int or not 0 <= channel <= 30
                or type(handle) is not int or not 0x10000 <= handle <= 0xffffffff
                or handle in device.sdp_service_records):
            raise ValueError("invalid gateway registration")
        self._authorize = authorize
        self._report = report
        self._server = server
        self._handle = handle
        self._record = None
        self._dlc = self._sink = None
        self._ready = self._closed = False
        self._listener = self._accept
        self.channel = server.listen(self._listener, channel=channel)
        if not self.channel:
            raise ValueError("gateway channel unavailable")
        try:
            self._record = _record(handle, self.channel)
            device.sdp_service_records[handle] = self._record
            self._report("registered")
        except Exception:
            self.close()
            raise RuntimeError("gateway registration failed") from None

    def _allowed(self, dlc):
        try:
            link = dlc.multiplexer.l2cap_channel.connection
            return link is not None and self._authorize(link) is True
        except Exception:
            return False

    def _accept(self, dlc):
        self._attach(dlc, self.channel)

    def accept_outbound(self, link, remote_channel, dlc):
        """Attach to a discovered HF server. Our AG listener keeps its own channel."""
        if (type(remote_channel) is not int or not 1 <= remote_channel <= 30
                or dlc.multiplexer.role != rfcomm.Multiplexer.Role.INITIATOR
                or dlc.multiplexer.l2cap_channel.connection is not link
                or dlc.state != rfcomm.DLC.State.CONNECTED or dlc.dlci != remote_channel << 1
                or not link.authenticated or not link.is_encrypted):
            return False
        return self._attach(dlc, remote_channel)

    def _attach(self, dlc, channel):
        if (self._closed or self._dlc is not None or dlc.sink is not None
                or dlc.dlci >> 1 != channel or not self._allowed(dlc)):
            self._report("rejected")
            return False
        self._dlc = dlc
        dlc.on(dlc.EVENT_CLOSE, self._detach)
        try:
            self._report("rfcomm")
            if not self._closed:
                _Negotiation(dlc, self)
        except Exception:
            self._failed()
        return self._current(dlc)

    def _failed(self):
        try:
            self._report("failed")
        finally:
            self.close()

    def _current(self, dlc):
        if self._closed or self._dlc is not dlc:
            return False
        if dlc.sink != self._sink or not self._allowed(dlc):
            self.close()
            return False
        return True

    def _complete(self, dlc):
        if self._current(dlc) and not self._ready:
            self._ready = True
            self._report("slc")

    @property
    def ready(self) -> bool:
        return self._ready and self._current(self._dlc)

    def _detach(self, *_):
        """A closed RFCOMM DLC does not unregister the SDP record."""
        self._ready = False
        if self._dlc is not None:
            self._dlc.remove_listener(self._dlc.EVENT_CLOSE, self._detach)
            if self._dlc.sink == self._sink:
                self._dlc.sink = None
            self._dlc = self._sink = None

    def close(self):
        """Unregister this service only. The caller still owns the link."""
        if self._closed:
            return
        self._closed = True
        self._detach()
        if self._server.acceptors.get(self.channel) is self._listener:
            self._server.acceptors.pop(self.channel)
            self._server.dlc_configs.pop(self.channel, None)
        records = self._server.device.sdp_service_records
        if self._record is not None and records.get(self._handle) is self._record:
            records.pop(self._handle)
        self._report("closed")


def install(device, server, *, authorize: Callable[[object], bool], report: Callable[[str], None],
            handle: int = 0x10001, channel: int = 0) -> Gateway:
    """Install on a private Bumble server. authorize must synchronously return True."""
    return Gateway(device, server, authorize=authorize, report=report, handle=handle, channel=channel)
