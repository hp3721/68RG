"""One virtual phone service on a private Bumble server.

The caller owns the RFCOMM server, controller connection and transport shutdown.
Only fixed progress events leave this module.
"""

from __future__ import annotations

from bumble import core, rfcomm, sdp


_PHONE = core.UUID("00000000-DECA-FADE-DECA-DEAFDECACAFE")
_STAGES = {
    "detect": ("syn", "detect"),
    "syn": ("ack", "syn"),
    "ack": ("done", "link_ack"),
}


def _record(handle, channel):
    attr, element = sdp.ServiceAttribute, sdp.DataElement
    return [
        attr(sdp.SDP_SERVICE_RECORD_HANDLE_ATTRIBUTE_ID, element.unsigned_integer_32(handle)),
        attr(sdp.SDP_SERVICE_CLASS_ID_LIST_ATTRIBUTE_ID, element.sequence([element.uuid(_PHONE)])),
        attr(sdp.SDP_PROTOCOL_DESCRIPTOR_LIST_ATTRIBUTE_ID, element.sequence([
            element.sequence([element.uuid(core.BT_L2CAP_PROTOCOL_ID)]),
            element.sequence([element.uuid(core.BT_RFCOMM_PROTOCOL_ID),
                              element.unsigned_integer_8(channel)]),
        ])),
        attr(sdp.SDP_BROWSE_GROUP_LIST_ATTRIBUTE_ID,
             element.sequence([element.uuid(sdp.SDP_PUBLIC_BROWSE_ROOT)])),
        attr(sdp.SDP_BLUETOOTH_PROFILE_DESCRIPTOR_LIST_ATTRIBUTE_ID, element.sequence([
            element.sequence([element.uuid(core.BT_SERIAL_PORT_SERVICE),
                              element.unsigned_integer_16(0x0102)]),
        ])),
        attr(0x0100, element.text_string(b"iAP2")),
    ]


class _Session:
    def __init__(self, service, dlc, link):
        self.service = service
        self.dlc = dlc
        self.link = link
        self.exchange = None

    def new_exchange(self):
        return self.service._factory()

    def link_complete(self):
        # The default link check ends here. Keep an inert sink until close.
        self.exchange = None
        self.service._report("link_ack")

    def attach(self):
        self.dlc.on(self.dlc.EVENT_CLOSE, self.detach)
        try:
            self.service._report("rfcomm")
            if self.service._session is not self:
                return
            exchange = self.new_exchange()
            if (exchange.state != "detect" or not callable(exchange.feed)
                    or self.service._allowed(self.dlc) is not self.link or self.dlc.sink is not None):
                raise ValueError
            # Assigning a Bumble sink may immediately deliver queued fragments.
            if self.service._session is self:
                self.exchange = exchange
                self.dlc.sink = self.receive
        except Exception:
            self.fail()

    def current(self):
        if self.service._closed or self.service._session is not self or self.exchange is None:
            return False
        if self.dlc.sink != self.receive or self.service._allowed(self.dlc) is not self.link:
            self.fail()
            return False
        return not self.service._closed and self.service._session is self

    def receive(self, data):
        try:
            if not self.current():
                return
            # Stop exactly at the ACK, including when another frame is queued
            # in the same RFCOMM delivery. Never hand its tail to the exchange.
            for byte in data:
                stage = self.exchange.state
                reply = self.exchange.feed(bytes((byte,)))
                if not isinstance(reply, bytes):
                    raise ValueError
                if self.exchange.state == stage and not reply:
                    continue
                expected, event = _STAGES[stage]
                if self.exchange.state != expected or (expected == "done" and reply):
                    raise ValueError
                if not self.current():
                    return
                if reply:
                    self.dlc.write(reply)
                    if not self.current():
                        return
                if expected == "done":
                    self.link_complete()
                    return
                self.service._report(event)
                if not self.current():
                    return
        except Exception:
            self.fail()

    def fail(self):
        if self.service._session is self:
            try:
                self.service._report("failed")
            finally:
                self.detach()

    def detach(self, *_):
        if self.service._session is not self:
            return
        self.service._session = None
        self.exchange = None
        self.dlc.remove_listener(self.dlc.EVENT_CLOSE, self.detach)
        if self.dlc.sink == self.receive:
            self.dlc.sink = None
        self.service._report("detached")


class PhoneService:
    """One owned registration and at most one active DLC on the caller's loop."""

    def __init__(self, device, server, *, authorize, report, exchange_factory=None,
                 session_factory=None, handle, channel):
        if exchange_factory is not None:
            if session_factory is not None or not callable(exchange_factory):
                raise ValueError("invalid phone factory")
            session_factory = _Session
        if (server.device is not device or not callable(authorize) or not callable(report)
                or not callable(session_factory) or type(channel) is not int or not 0 <= channel <= 30
                or type(handle) is not int or not 0x10000 <= handle <= 0xffffffff
                or handle in device.sdp_service_records):
            raise ValueError("invalid phone registration")
        self._authorize = authorize
        self._report = report
        self._factory = exchange_factory
        self._session_factory = session_factory
        self._server = server
        self._handle = handle
        self._record = None
        self._session = None
        self._reverse = None
        self._closed = False
        self._listener = self._accept
        self.channel = server.listen(self._listener, channel=channel)
        if not self.channel:
            raise ValueError("phone channel unavailable")
        try:
            self._record = _record(handle, self.channel)
            device.sdp_service_records[handle] = self._record
            self._report("registered")
        except Exception:
            self.close()
            raise RuntimeError("phone registration failed") from None

    def _allowed(self, dlc):
        try:
            mux = dlc.multiplexer
            link = mux.l2cap_channel.connection
            direct = (mux.role == rfcomm.Multiplexer.Role.RESPONDER and dlc.dlci == self.channel << 1)
            reverse = self._reverse is not None and self._reverse.owns(dlc)
            if ((direct or reverse) and dlc.state == rfcomm.DLC.State.CONNECTED
                    and link.authenticated is True and link.is_encrypted is True
                    and self._authorize(link) is True):
                return link
        except Exception:
            pass
        return None

    def bind_initiator(self, mux, link):
        """Allow the other end to open this service on the existing HF session."""
        from reverse_dlc import bind
        if self._closed or self._reverse is not None:
            raise ValueError("phone mux unavailable")
        binding = bind(mux, self, link, self._report)
        self._reverse = binding

        def release():
            if self._reverse is binding:
                self._reverse = None
                binding.close(cause="end_hf_release")
        return release

    def _accept(self, dlc):
        if self._closed:
            return
        link = self._allowed(dlc)
        if self._closed or link is None or self._session is not None or dlc.sink is not None:
            self._report("rejected")
            return
        try:
            session = self._session_factory(self, dlc, link)
            if session is not None and (not callable(session.attach) or not callable(session.detach)):
                raise ValueError
            if (session is not None and not self._closed and self._factory is None
                    and self._allowed(dlc) is not link):
                session = None
        except Exception:
            if not self._closed:
                self._report("failed")
            return
        if self._closed:
            return
        if session is None or self._session is not None or dlc.sink is not None:
            self._report("rejected")
            return
        # A sink can deliver queued data, including a close, inside attach().
        self._session = session
        try:
            session.attach()
        except Exception:
            if self._session is session:
                try:
                    self._report("failed")
                finally:
                    self._detach(session)

    def _detach(self, session):
        if session is not None and self._session is session:
            try:
                session.detach()
            finally:
                if self._session is session:
                    self._session = None

    def close(self):
        if self._closed:
            return
        self._closed = True
        binding, self._reverse = self._reverse, None
        try:
            try:
                if binding is not None:
                    binding.close()
            finally:
                self._detach(self._session)
        finally:
            if self._server.acceptors.get(self.channel) is self._listener:
                self._server.acceptors.pop(self.channel)
                self._server.dlc_configs.pop(self.channel, None)
            records = self._server.device.sdp_service_records
            if self._record is not None and records.get(self._handle) is self._record:
                records.pop(self._handle)
            self._report("closed")


def install(device, server, *, authorize, report, exchange_factory=None, session_factory=None,
            handle: int = 0x10002, channel: int = 0) -> PhoneService:
    """Supply one local exchange factory or a session_factory(service, dlc, link).

    The session factory returns an unattached session or None to decline.
    Its synchronous attach and detach own the DLC callbacks. The caller
    owns any asynchronous shutdown.
    """
    return PhoneService(device, server, authorize=authorize, report=report,
                        exchange_factory=exchange_factory, session_factory=session_factory,
                        handle=handle, channel=channel)
