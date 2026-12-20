"""One remote-opened virtual phone DLC on a Bumble 0.0.236 initiator mux.

The caller owns the HF channel and mux. Install after mux.connect(), before
opening HF, and close the binding before tearing down that mux.
"""

from bumble import core, rfcomm


class _Incoming(rfcomm.DLC):
    """A responder's SABM, not a UA for our outgoing HF DLC, opens this DLC."""

    # The projection listener receives a synchronous, argument-free CLOSE
    # from Bumble. Keep the triggering branch on this DLC only.
    _iap_end = None

    def on_frame(self, frame):
        owner = self.owner
        if not owner.current(self):
            owner.drop(self)
            return
        if frame.dlci != self.dlci:
            return
        # On an initiator mux a response to our DISC carries C/R=1, even
        # on a remote-opened DLC. Never let a UA open this incoming channel.
        if frame.type == rfcomm.FrameType.UA:
            if (self.state == self.State.DISCONNECTING and self.role == self.multiplexer.role
                    and frame.c_r == 1 and frame.p_f == 1 and not frame.information):
                try:
                    if self.disconnection_result is not None and not self.disconnection_result.done():
                        self._iap_end = "end_local_ua"
                        super().on_ua_frame(frame)
                finally:
                    # Bumble removes its mux entry. Release our slot as well.
                    owner.drop(self)
            return
        if frame.c_r:
            return
        if frame.type == rfcomm.FrameType.DISC and frame.p_f and not frame.information:
            self._iap_end = "end_remote_disc"
            try:
                super().on_disc_frame(frame)
            finally:
                # Bumble acknowledges a remote DISC but leaves the DLC installed.
                owner.drop(self)
        elif (frame.type == rfcomm.FrameType.SABM and frame.p_f and not frame.information
              and self.state == self.State.CONNECTING):
            if owner.service._session is not None:
                owner.reject(self)
                return
            try:
                super().on_sabm_frame(frame)
            except Exception:
                owner.reject(self)
                return
            owner.opened(self)
        elif frame.type == rfcomm.FrameType.UIH and owner.owns(self):
            if 0 <= len(frame.information) - frame.p_f <= self.rx_max_frame_size:
                super().on_uih_frame(frame)


class _Binding:
    def __init__(self, mux, service, link, report):
        self.mux, self.service, self.link, self.report = mux, service, link, report
        self.serial = mux.l2cap_channel
        self.dlc = None
        self.closed = False
        channel = self.channel = service.channel
        if (type(channel) is not int or not 1 <= channel <= 30 or not callable(report)
                or mux.acceptor is not None or not self.live()
                or "on_uih_frame" in vars(mux) or "on_dm_frame" in vars(mux)):
            raise ValueError("unavailable reverse DLC")
        self.dlci = (channel << 1) | 1
        self.original_uih, self.original_dm = mux.on_uih_frame, mux.on_dm_frame
        # on_pdu dispatches via these two methods. No class or server changes.
        mux.on_uih_frame, mux.on_dm_frame = self.uih, self.dm
        self.serial.on(self.serial.EVENT_CLOSE, self.close)

    def live(self):
        link, mux, service = self.link, self.mux, self.service
        try:
            return (not self.closed and not service._closed
                    and mux.role == rfcomm.Multiplexer.Role.INITIATOR
                    # Outbound HF PN/UA may still be in flight on the even DLCI.
                    and mux.state in (mux.State.CONNECTED, mux.State.OPENING)
                    and mux.l2cap_channel is self.serial and self.serial.connection is link
                    and self.serial.psm == rfcomm.RFCOMM_PSM
                    and self.serial.state == self.serial.State.OPEN
                    and link.transport == core.PhysicalTransport.BR_EDR
                    and link.device is service._server.device
                    and link.device.lookup_connection(link.handle) is link
                    and link.authenticated is True and link.is_encrypted is True
                    and service.channel == self.channel
                    and service._server.acceptors.get(self.channel) is service._listener
                    and service._authorize(link) is True)
        except Exception:
            return False

    def current(self, dlc):
        return (dlc is not None and dlc is self.dlc and dlc.multiplexer is self.mux
                and dlc.dlci == self.dlci and self.mux.dlcs.get(self.dlci) is dlc
                and self.live())

    def owns(self, dlc):
        return self.current(dlc) and dlc.state == rfcomm.DLC.State.CONNECTED

    def uih(self, frame):
        data = frame.information
        if not data:
            return
        if data[0] >> 2 != rfcomm.MccType.PN:
            return self.original_uih(frame)
        if (frame.dlci or frame.c_r or frame.p_f or len(data) != 10
                or not data[0] & 1 or data[1] != 17):
            self.report("reverse_rejected")
            return
        if not data[0] & 2:
            # Bumble would use any PN response to complete its outgoing open.
            pending = self.mux.open_pn
            if pending and data[2] == pending.dlci and not data[2] & 1:
                return self.original_uih(frame)
            self.report("reverse_rejected")
            return
        if (data[2] != self.dlci or data[3] != 0xf0 or data[9] > 7
                or not self.live() or self.service._session is not None
                or self.dlc is not None or self.dlci in self.mux.dlcs):
            self.report("reverse_rejected")
            return
        config = self.service._server.accept_dlc(self.channel)
        # Bumble's PN constructor logs the grant for zero. A zero grant simply
        # queues TX until a credit-bearing UIH arrives, as in the stock DLC.
        offered = int.from_bytes(data[6:8], "little")
        if not config or not 1 <= config[1] <= 7 or not 2 <= offered <= 0x7fff:
            self.report("reverse_rejected")
            return
        size = min(offered, config[0], self.serial.peer_mtu - 5)
        if size < 2:
            self.report("reverse_rejected")
            return
        dlc = _Incoming(self.mux, self.dlci, size, data[9], size, config[1])
        dlc.owner = self
        self.dlc = self.mux.dlcs[self.dlci] = dlc
        try:
            dlc.accept()
            self.report("reverse_pn")
        except Exception:
            self.reject(dlc)

    def opened(self, dlc):
        try:
            if self.owns(dlc):
                self.service._accept(dlc)
                if self.owns(dlc) and callable(dlc.sink):
                    self.report("reverse_open")
                    return
        except Exception:
            pass
        self.reject(dlc)

    def dm(self, frame):
        if frame.dlci != self.dlci:
            return self.original_dm(frame)
        if self.dlc is not None:
            self.drop(self.dlc, cause="end_remote_dm")

    def reject(self, dlc):
        self.drop(dlc)
        self.report("reverse_rejected")

    def drop(self, dlc, *, cause="end_binding"):
        if self.dlc is not dlc:
            return
        if dlc._iap_end is None:
            dlc._iap_end = cause
        self.dlc = None
        if self.mux.dlcs.get(self.dlci) is dlc:
            del self.mux.dlcs[self.dlci]
        if dlc.state not in (dlc.State.RESET, dlc.State.DISCONNECTED):
            dlc.abort()
        self.report("reverse_closed")

    def close(self, *_, cause="end_mux"):
        if self.closed:
            return
        self.closed = True
        self.serial.remove_listener(self.serial.EVENT_CLOSE, self.close)
        if self.mux.on_uih_frame == self.uih:
            del self.mux.on_uih_frame
        if self.mux.on_dm_frame == self.dm:
            del self.mux.on_dm_frame
        if self.dlc is not None:
            self.drop(self.dlc, cause=cause)

    __call__ = close


def bind(mux, phone_service, link, report):
    """Return an instance-scoped binding with owns(dlc) and idempotent close()."""
    return _Binding(mux, phone_service, link, report)
