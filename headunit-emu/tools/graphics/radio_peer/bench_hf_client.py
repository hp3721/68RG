"""One optional outbound Hands-Free trial on an existing virtual Classic link.

Run in a caller-owned task. authorize(link) must return True for the current
approved virtual peer throughout. on_dlc(link, remote_channel, dlc) must
synchronously install the AG sink and return True. The caller owns the sink,
its SLC state and the ACL. Cancel the task to stop the trial or yield to the
guest. The timeout covers setup only, so the owner supplies the overall
deadline. No addresses, service data or exception details enter report(label).
"""
from __future__ import annotations

import asyncio
import inspect

from bumble import core, rfcomm, sdp

if __package__:
    from .bench_pipe import Bus
else:
    from bench_pipe import Bus


_CLASS = sdp.SDP_SERVICE_CLASS_ID_LIST_ATTRIBUTE_ID
_PROTOCOL = sdp.SDP_PROTOCOL_DESCRIPTOR_LIST_ATTRIBUTE_ID
_E = sdp.DataElement


class _Done(Exception):
    pass


def _sequence(element):
    if element.type != _E.SEQUENCE:
        raise ValueError
    return element.value


def _uuid(element):
    if element.type != _E.UUID:
        raise ValueError
    return element.value


def _channel(records):
    """A 111E query can also match an AG's profile descriptor."""
    found = None
    for record in records:
        fields = {a.id: a.value for a in record}
        if len(fields) != len(record):
            raise ValueError
        classes = [_uuid(e) for e in _sequence(fields[_CLASS])]
        if core.BT_HANDSFREE_SERVICE not in classes:
            continue
        if core.BT_HANDSFREE_AUDIO_GATEWAY_SERVICE in classes or found is not None:
            raise ValueError
        l2cap, serial = _sequence(fields[_PROTOCOL])
        protocol, *params = _sequence(l2cap)
        if params:
            psm, = params
            if (psm.type != _E.UNSIGNED_INTEGER or psm.value_size != 2
                    or psm.value != rfcomm.RFCOMM_PSM):
                raise ValueError
        transport, number = _sequence(serial)
        if (_uuid(protocol) != core.BT_L2CAP_PROTOCOL_ID
                or _uuid(transport) != core.BT_RFCOMM_PROTOCOL_ID
                or number.type != _E.UNSIGNED_INTEGER or number.value_size != 1
                or type(number.value) is not int or not 1 <= number.value <= 30):
            raise ValueError
        found = number.value
    return found


def _approved(callback, *args):
    result = callback(*args)
    if inspect.iscoroutine(result):
        result.close()
    return result is True


class _Trial:
    def __init__(self, link, authorize, on_dlc, report, timeout, on_mux=None):
        self.link, self.authorize = link, authorize
        self.on_dlc, self.report = on_dlc, report
        self.on_mux, self.release_mux = on_mux, None
        self.loop = asyncio.get_running_loop()
        self.deadline = self.loop.time() + timeout
        self.ended = self.loop.create_future()
        self.directory = self.client = self.dlc = self.sink = None
        self.listeners = []

    def stop(self, *_):
        if not self.ended.done():
            self.ended.set_result(None)

    def encryption_changed(self, *_):
        if self.link.is_encrypted is not True:
            self.stop()

    def watch(self, obj, event, callback=None):
        listener = callback or self.stop
        obj.on(event, listener)
        self.listeners.append((obj, event, listener))

    def finish(self, label):
        self.report(label)
        raise _Done

    def live(self):
        return self.link.device.lookup_connection(self.link.handle) is self.link

    def check(self, *, exclusive=False):
        link = self.link
        if self.sink is None and self.loop.time() >= self.deadline:
            raise TimeoutError
        if (self.ended.done() or link.transport != core.PhysicalTransport.BR_EDR
                or not self.live() or link.authenticated is not True or link.is_encrypted is not True
                or not _approved(self.authorize, link)):
            self.finish("hf_unavailable")
        if self.sink is not None and (
                self.dlc.sink is not self.sink or self.dlc.state != rfcomm.DLC.State.CONNECTED
                or self.client.multiplexer.state != rfcomm.Multiplexer.State.CONNECTED):
            self.finish("hf_closed")
        if exclusive:
            channels = link.device.l2cap_channel_manager.channels.get(link.handle, {})
            for channel in channels.values():
                if (channel.psm in (sdp.SDP_PSM, rfcomm.RFCOMM_PSM)
                        and channel is not getattr(self.directory, "channel", None)
                        and channel is not getattr(self.client, "l2cap_channel", None)):
                    self.finish("hf_busy")

    async def open(self):
        self.check(exclusive=True)
        self.report("hf_sdp_query")
        self.directory = sdp.Client(self.link)
        await self.directory.connect()
        self.check(exclusive=True)
        channel = self.directory.channel
        if channel.connection is not self.link:
            self.finish("hf_unavailable")
        channel.on(channel.EVENT_CLOSE, self.stop)
        try:
            records = await self.directory.search_attributes(
                [core.BT_HANDSFREE_SERVICE], [_CLASS, _PROTOCOL])
        finally:
            channel.remove_listener(channel.EVENT_CLOSE, self.stop)
        self.check(exclusive=True)
        await self.directory.disconnect()
        self.check(exclusive=True)
        try:
            number = _channel(records)
        except (AttributeError, KeyError, TypeError, ValueError):
            self.finish("hf_sdp_invalid")
        if number is None:
            self.finish("hf_sdp_empty")
        self.report("hf_sdp_found")

        self.client = rfcomm.Client(self.link)
        mux = await self.client.start()
        self.check(exclusive=True)
        channel = self.client.l2cap_channel
        if (mux.role != rfcomm.Multiplexer.Role.INITIATOR or mux.l2cap_channel is not channel
                or channel.connection is not self.link):
            self.finish("hf_unavailable")
        self.watch(channel, channel.EVENT_CLOSE)
        self.report("hf_mux_open")
        if self.on_mux is not None:
            self.release_mux = self.on_mux(mux, self.link)
            self.check(exclusive=True)
        dlc = await mux.open_dlc(number)
        self.check(exclusive=True)
        if (dlc.multiplexer is not mux or dlc.dlci != number << 1
                or dlc.state != rfcomm.DLC.State.CONNECTED or dlc.sink is not None):
            self.finish("hf_dlc_rejected")
        self.dlc = dlc
        self.watch(dlc, dlc.EVENT_CLOSE)
        if not _approved(self.on_dlc, self.link, number, dlc) or not callable(dlc.sink):
            self.finish("hf_dlc_rejected")
        self.sink = dlc.sink
        self.check()
        self.report("hf_dlc_attached")

    def _guest_eof(self):
        # Bus enters with the controller reader first and the guest reader
        # second. Only a normal guest EOF finishes the latter before bus
        # shutdown. The ACL can remain registered until local.power_off().
        host = getattr(self.link.device, "host", None)
        bus = getattr(host, "controller", None)
        if (type(bus) is not Bus or bus.sink is not host or bus.closing
                or bus.guest_in is None or len(bus.tasks) != 2):
            return False
        controller, guest = bus.tasks
        return (not controller.done() and guest.done() and not guest.cancelled()
                and guest.exception() is None)

    def _abort_channel(self, channel):
        # Bumble 0.0.236 abort emits CLOSE, which unwinds the mux and DLCs.
        # Unlike disconnect(), it leaves channel removal to the caller.
        manager = self.link.device.l2cap_channel_manager
        handle, cid = self.link.handle, channel.source_cid
        if manager is not channel.manager or manager.find_channel(handle, cid) is not channel:
            raise RuntimeError
        try:
            channel.abort()
        finally:
            if channel.state == channel.State.CLOSED and manager.find_channel(handle, cid) is channel:
                manager.on_channel_closed(channel)
        if channel.state != channel.State.CLOSED or manager.find_channel(handle, cid) is channel:
            raise RuntimeError

    async def close(self):
        for obj, event, listener in self.listeners:
            obj.remove_listener(event, listener)
        # Bound each layer separately. A stalled DISC must not prevent the
        # underlying channel from being released. Never disconnect the ACL.
        mux = getattr(self.client, "multiplexer", None)
        serial = getattr(self.client, "l2cap_channel", None)
        directory = getattr(self.directory, "channel", None)
        incomplete = cancelled = False
        guest_eof = self._guest_eof()
        if self.release_mux is not None:
            try:
                self.release_mux()
            except Exception:
                incomplete = True
            self.release_mux = None
        for obj, channel in ((self.dlc, serial), (mux, serial), (serial, serial),
                             (directory, directory)):
            if obj is None or channel is None:
                continue
            try:
                if not self.live() or channel.connection is not self.link:
                    continue
                if channel.state != channel.State.OPEN:
                    # A timed-out SDP close can leave WAIT_DISCONNECT. Do
                    # not send a second DISC or claim a completed release.
                    if channel.state != channel.State.CLOSED:
                        incomplete = True
                    continue
                if guest_eof:
                    # No guest remains to acknowledge DISC. Release only the
                    # trial's own L2CAP endpoints, never the shared ACL.
                    if obj is channel:
                        self._abort_channel(channel)
                    continue
                if obj is not channel and obj.state != obj.State.CONNECTED:
                    continue
                await asyncio.wait_for(obj.disconnect(), 1)
            except asyncio.CancelledError:
                cancelled = cancelled or asyncio.current_task().cancelling() > 0
                incomplete = True
            except Exception:
                incomplete = True
        if incomplete:
            self.report("hf_cleanup_incomplete")
        if cancelled:
            raise asyncio.CancelledError


async def run(link, *, authorize, on_dlc, report, timeout=10.0, on_mux=None) -> None:
    """Bound setup in seconds, then hold the DLC until closure or cancellation."""
    if (type(timeout) not in (int, float) or not 0 < timeout <= 60
            or any(not callable(cb) or inspect.iscoroutinefunction(cb)
                   for cb in (authorize, on_dlc, report))):
        raise ValueError("invalid virtual HF trial configuration")
    trial = _Trial(link, authorize, on_dlc, report, timeout, on_mux)
    pending = None
    try:
        trial.check()
        trial.watch(link, link.EVENT_DISCONNECTION)
        trial.watch(link, link.EVENT_CONNECTION_ENCRYPTION_CHANGE, trial.encryption_changed)
        pending = asyncio.create_task(trial.open())
        while not trial.ended.done():
            wait = 0.25
            if pending is not None:
                wait = min(wait, trial.deadline - trial.loop.time())
                if wait <= 0:
                    raise TimeoutError
            await asyncio.wait([trial.ended, pending] if pending else [trial.ended],
                               timeout=wait, return_when=asyncio.FIRST_COMPLETED)
            if trial.ended.done():
                break
            if pending is not None and pending.done():
                pending.result()
                pending = None
            trial.check()
        report("hf_closed")
    except _Done:
        pass
    except asyncio.CancelledError:
        if asyncio.current_task().cancelling():
            raise
        report("hf_interrupted")
    except TimeoutError:
        report("hf_timeout")
    except Exception:
        report("hf_incomplete")
    finally:
        try:
            if pending is not None:
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)
        finally:
            await trial.close()
