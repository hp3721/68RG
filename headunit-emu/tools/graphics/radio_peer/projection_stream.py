"""Opaque, bounded application stream for a manually approved virtual DLC.

The owner supplies a connected socketpair. No sockets are opened here.
Each record is a big-endian type and length followed by exactly that body.
Both CLOSED records require the owner to finish prior writes before ACK.
"""
import asyncio
import socket
import struct


OPEN, FROM_DLC, CLOSED, TO_DLC, ACK, CLOSE, CLOSED_REMOTE_DISC = range(1, 8)
HEADER = struct.Struct(">BH")
MAX_BODY = 4096
IO_TIMEOUT = 5.0
# A remote close can precede the supervisor's teardown by the whole attempt.
# Mirror live_session.MAX_SECONDS without importing the live bench in this
# isolated host. An unconfirmed disconnect still has only IO_TIMEOUT.
ACK_TIMEOUT = 150.0 + 2 * IO_TIMEOUT
_END_EVENTS = frozenset("""
    end_remote_disc end_local_ua end_remote_dm end_hf_release end_mux end_acl
    end_binding end_service end_host_close end_dlc end_io end_io_timeout
    end_drain_timeout end_close_timeout
""".split())


def require_private_socket(stream):
    if not isinstance(stream, socket.socket) or stream.type != socket.SOCK_STREAM:
        raise ValueError("connected socketpair required")
    try:
        endpoints = stream.getsockname(), stream.getpeername()
        if stream.family == getattr(socket, "AF_UNIX", None):
            if not any(endpoints):
                return
        elif stream.family in (socket.AF_INET, socket.AF_INET6):
            # Windows socketpair uses two connected loopback endpoints.
            if all(endpoint[0] in ("127.0.0.1", "::1") for endpoint in endpoints):
                return
    except OSError:
        pass
    raise ValueError("private socketpair required")


class ProjectionStream:
    """One socket, one event loop, and at most one active or retiring DLC."""

    def __init__(self, stream):
        require_private_socket(stream)
        self.stream = stream
        self.loop = None
        self.outgoing = asyncio.Queue(maxsize=32)
        self.tasks = set()
        self._timeouts = {}
        self.active = None
        self.retiring = None
        self.ack_timer = None
        self.closed = False

    def start(self):
        if self.loop is not None or self.closed:
            raise ValueError("projection stream is not fresh")
        self.loop = asyncio.get_running_loop()
        self.stream.setblocking(False)
        self._watch(self._read())
        self._watch(self._write())

    def _watch(self, operation):
        def done(task):
            self.tasks.discard(task)
            timeout = self._timeouts.pop(task, "end_io_timeout")
            if task.cancelled():
                self._abort()
            elif (error := task.exception()) is not None:
                self._abort(cause=timeout if isinstance(error, TimeoutError) else "end_io")

        task = self.loop.create_task(operation)
        self.tasks.add(task)
        task.add_done_callback(done)

    def __call__(self, service, dlc, link):
        # PhoneService checks its approved link both before and after this
        # call. In particular, never attach a second DLC while awaiting ACK.
        if (self.closed or self.loop is not asyncio.get_running_loop()
                or self.active is not None or self.retiring is not None
                or service._allowed(dlc) is not link or link is None):
            return None
        return _Channel(self, service, dlc, link)

    def _enqueue(self, session, kind, body=b""):
        if not self.closed:
            self.outgoing.put_nowait((session, kind, body))

    async def _write(self):
        while True:
            session, kind, body = await self.outgoing.get()
            try:
                # Preserve the final bytes queued by a DLC immediately before
                # it closed. FIFO ordering puts them before its CLOSED barrier.
                if kind == OPEN:
                    session.announced = True
                elif kind in (CLOSED, CLOSED_REMOTE_DISC):
                    self.ack_timer = self.loop.call_later(ACK_TIMEOUT, self._abort)
                async with asyncio.timeout(IO_TIMEOUT):
                    await self.loop.sock_sendall(self.stream, HEADER.pack(kind, len(body)) + body)
            finally:
                self.outgoing.task_done()

    async def _read(self):
        buffer = bytearray()
        due = None
        while True:
            async with asyncio.timeout_at(due):
                part = await self.loop.sock_recv(self.stream, MAX_BODY * 2)
            if not part:
                self._abort()
                return
            buffer.extend(part)
            while buffer:
                if self.active is None and self.retiring is None:
                    raise ValueError("record outside DLC lifetime")
                if len(buffer) < HEADER.size:
                    break
                kind, size = HEADER.unpack_from(buffer)
                if not ((kind == TO_DLC and 1 <= size <= MAX_BODY)
                        or (kind in (ACK, CLOSE) and size == 0)):
                    raise ValueError("invalid projection record")
                end = HEADER.size + size
                if len(buffer) < end:
                    break
                payload = bytes(buffer[HEADER.size:end])
                del buffer[:end]
                due = None
                if self.retiring is not None:
                    if kind == TO_DLC:
                        continue  # Already in transit when CLOSED was sent.
                    if kind == CLOSE and not self.retiring.closing:
                        # The DLC closed locally while the owner was sending
                        # CLOSE. Consume exactly one crossing request, never
                        # apply it to another channel or repeat CLOSED.
                        self.retiring.closing = True
                        continue
                    if kind != ACK or self.ack_timer is None or buffer:
                        raise ValueError("invalid close acknowledgment")
                    self.ack_timer.cancel()
                    self.ack_timer = self.retiring = None
                    continue
                current = self.active
                if kind == ACK or not current.announced or current.closing or not current.current():
                    raise ValueError("record for an inactive DLC")
                if kind == CLOSE:
                    current.closing = True
                    self._watch(current.disconnect())
                else:
                    await current.forward(payload)
            if buffer and due is None:
                due = self.loop.time() + IO_TIMEOUT

    def _abort(self, *, cause="end_io"):
        if self.closed:
            return
        self.closed = True
        if self.ack_timer is not None:
            self.ack_timer.cancel()
        for task in self.tasks:
            if not task.done():
                task.cancel()
        self.stream.close()
        if self.active is not None:
            self.active.detach(cause=cause)
        self.retiring = self.ack_timer = None
        while not self.outgoing.empty():
            self.outgoing.get_nowait()
            self.outgoing.task_done()

    async def wait_closed(self):
        try:
            if self.active is not None:
                self.active.detach(cause="end_service")
            if not self.closed:
                await asyncio.wait_for(self.outgoing.join(), 1)
        except TimeoutError:
            pass
        finally:
            self._abort()
            drained = tuple(self.tasks)
            await asyncio.gather(*drained, return_exceptions=True)
            self.tasks.difference_update(drained)


class _Channel:
    def __init__(self, owner, service, dlc, link):
        self.owner, self.service, self.dlc, self.link = owner, service, dlc, link
        self.announced = False
        self.closing = False
        self.draining = None
        self.finished = asyncio.Event()

    def current(self):
        return (self.owner.active is self and not self.owner.closed
                and self.service._session is self and not self.service._closed
                and self.dlc.sink == self.receive and self.service._allowed(self.dlc) is self.link)

    def attach(self):
        if (self.service._session is not self or self.service._closed or self.dlc.sink is not None
                or self.owner.active is not None or self.owner.retiring is not None
                or self.owner.closed or self.service._allowed(self.dlc) is not self.link):
            raise ValueError("virtual DLC unavailable")
        # Bumble stores addresses in HCI byte order. This is the *local*
        # Classic controller visible to the guest, never the guest's address.
        local = bytes(self.service._server.device.public_address)
        if len(local) != 6 or not any(local):
            raise ValueError("virtual controller unavailable")
        self.owner.active = self
        try:
            self.dlc.on(self.dlc.EVENT_CLOSE, self.detach)
            self.link.on(self.link.EVENT_DISCONNECTION, self._link_closed)
            self.owner._enqueue(self, OPEN, local[::-1])
            self.service._report("rfcomm")
            if self.owner.active is self:
                # Assigning the sink can deliver queued data synchronously.
                self.dlc.sink = self.receive
        except Exception:
            self.owner._abort()

    def receive(self, data):
        if self.owner.active is not self or self.closing:
            return
        try:
            if (not self.current() or not isinstance(data, (bytes, bytearray))
                    or not data):
                raise ValueError("invalid virtual delivery")
            for start in range(0, len(data), MAX_BODY):
                self.owner._enqueue(self, FROM_DLC, bytes(data[start:start + MAX_BODY]))
        except Exception:
            self.owner._abort()

    async def forward(self, payload):
        # Keep one write in flight. A DLC abort may never wake drain(), but
        # the reader still needs to receive ACK for that same closed channel.
        try:
            self.dlc.write(payload)
            drain = getattr(self.dlc, "drain", None)
            if callable(drain) and not self.finished.is_set():
                async with asyncio.timeout(IO_TIMEOUT):
                    self.draining = asyncio.ensure_future(drain())
                    await self.draining
        except asyncio.CancelledError:
            if asyncio.current_task().cancelling() or not self.finished.is_set():
                raise
        except Exception as error:
            if not self.finished.is_set():
                if self.draining is not None and isinstance(error, TimeoutError):
                    self.owner._timeouts[asyncio.current_task()] = "end_drain_timeout"
                raise
        finally:
            self.draining = None

    async def disconnect(self):
        try:
            async with asyncio.timeout(IO_TIMEOUT):
                if self.owner.active is self:
                    await self.dlc.disconnect()
                    await self.finished.wait()
        except (Exception, asyncio.CancelledError) as error:
            # Bumble abort cancels the disconnect future and emits CLOSE in
            # the same turn. The event is conclusive even before owner ACK.
            if not self.finished.is_set():
                if isinstance(error, TimeoutError):
                    self.owner._timeouts[asyncio.current_task()] = "end_close_timeout"
                raise

    def _link_closed(self, *_):
        self.detach(cause="end_acl")

    def _dlc_end(self):
        if self.service._closed:
            return "end_service"
        # Bumble may synchronously abort the DLC before the mux's own
        # close listener runs. Use only state from this DLC's current mux.
        mux = getattr(self.dlc, "multiplexer", None)
        serial = getattr(mux, "l2cap_channel", None)
        if (getattr(getattr(serial, "state", None), "name", None) == "CLOSED"
                or getattr(getattr(mux, "state", None), "name", None) in ("DISCONNECTED", "RESET")):
            return "end_mux"
        signal = getattr(self.dlc, "_iap_end", None)
        if type(signal) is str and signal in _END_EVENTS:
            return signal
        if self.closing:
            if getattr(getattr(self.dlc, "state", None), "name", None) == "DISCONNECTED":
                return "end_local_ua"
            return "end_host_close"
        return "end_dlc"

    def detach(self, *_, cause=None):
        if self.owner.active is not self:
            return
        self.owner.active = None
        self.finished.set()
        if self.draining is not None:
            self.draining.cancel()
        attached = self.service._session is self
        if attached:
            self.service._session = None
        if not self.owner.closed:
            self.owner.retiring = self
        # Only the first detach of this active channel reaches here. Neither
        # callback arguments nor exception details belong on the status pipe.
        kind = CLOSED
        try:
            event = self._dlc_end() if cause is None else cause
            # A reverse DLC reports its validated DISC synchronously during
            # drop(), after the mux slot is gone but before its binding ends.
            # A crossed local CLOSE still retires as an ordinary close.
            if (attached and cause is None and not self.closing and event == "end_remote_disc"
                    and (binding := getattr(self.service, "_reverse", None)) is not None
                    and getattr(self.dlc, "owner", None) is binding):
                kind = CLOSED_REMOTE_DISC
            self.service._report(event if type(event) is str and event in _END_EVENTS else "end_dlc")
        except Exception:
            pass  # Diagnostics must not alter retirement or acknowledgement.
        try:
            self.dlc.remove_listener(self.dlc.EVENT_CLOSE, self.detach)
            self.link.remove_listener(self.link.EVENT_DISCONNECTION, self._link_closed)
            if self.dlc.sink == self.receive:
                self.dlc.sink = None
            self.owner._enqueue(self, kind)
            self.service._report("detached")
        except Exception:
            self.owner._abort()
