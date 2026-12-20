"""Isolated Classic test host. H4 on stdio, fixed progress events on stderr.

The BlueZ pair stays virtual. Only an explicit --paired-first-request can
open the one-shot Windows phone check on a manually approved iAP channel.
"""
from __future__ import annotations

import asyncio
from contextlib import AsyncExitStack, nullcontext
import logging
import os
from pathlib import Path
import sys


def make_device(bus, report, compare, *, local_iap=False, phone=None):
    from bumble import device, host, keys, pairing, rfcomm
    import bench_hfp
    import bench_sdp

    class Delegate(pairing.PairingDelegate):
        def __init__(self):
            super().__init__(self.DISPLAY_OUTPUT_AND_YES_NO_INPUT)
            self.requested = False
            self.approved = False

        async def confirm(self, auto=False):
            report("comparison_unavailable")
            return False

        async def get_number(self):
            return None

        async def get_string(self, max_length=0):
            return None

        async def compare_numbers(self, number, digits):
            if self.requested or digits != 6 or not 0 <= number < 1000000:
                return False
            self.requested = True
            report("comparison_requested")
            if compare is not None:
                self.approved = await compare(number) is True
            report("comparison_accepted" if self.approved else "comparison_declined")
            return self.approved

    class PipeHost(host.Host):
        async def reset(self):
            # This is a software controller. No USB driver detection/init.
            await super().reset(driver_factory=None)

    config = device.DeviceConfiguration(
        name="GR86 Bench", class_of_device=0x200104,  # Audio, desktop computer
        le_enabled=False, classic_enabled=True, classic_accept_any=False,
        classic_smp_enabled=False, classic_ssp_enabled=True,
        connectable=False, discoverable=False,
    )
    local = device.Device(config=config, host=PipeHost(bus, bus))
    local.keystore = keys.MemoryKeyStore()
    delegate = Delegate()
    local.pairing_config_factory = lambda _: pairing.PairingConfig(delegate=delegate)

    def authorized(connection):
        return (delegate.approved and connection.authenticated and connection.is_encrypted
                and local.connections.get(connection.handle) is connection
                and bytes(connection.peer_address) == bus.scan.target)

    server = rfcomm.Server(local)
    bench_sdp.install(local, authorized, report)
    server.l2cap_server.on(server.l2cap_server.EVENT_CONNECTION, lambda *_: report("guest_rfcomm"))
    gateway = bench_hfp.install(local, server, authorize=authorized,
                                report=lambda event: report("hfp_" + event))
    iap = None
    if local_iap or phone is not None:
        try:
            import bench_iap
            from local_iap_link import LocalLink
            mode = (dict(exchange_factory=LocalLink) if phone is None
                    else dict(session_factory=phone))
            iap = bench_iap.install(local, server, authorize=authorized, **mode,
                                    report=lambda event: report("iap_" + event))
        except Exception:
            gateway.close()
            raise
    return local, delegate, gateway, iap


async def auto_virtual_compare(number):
    """Accept the current SSP request on this closed, disposable controller pair."""
    return type(number) is int and 0 <= number <= 999999


async def find_guest(local, scan):
    seen = asyncio.get_running_loop().create_future()

    def received(address, *_):
        if not seen.done() and bytes(address) == scan.target and scan.active:
            seen.set_result(address)

    def finished():
        if not seen.done():
            seen.set_result(None)

    local.on(local.EVENT_INQUIRY_RESULT, received)
    local.on(local.EVENT_INQUIRY_COMPLETE, finished)
    try:
        await local.start_discovery(auto_restart=False)
        address = await seen
        if local.discovering:
            await local.stop_discovery()
        return address if scan.active else None
    finally:
        local.remove_listener(local.EVENT_INQUIRY_RESULT, received)
        local.remove_listener(local.EVENT_INQUIRY_COMPLETE, finished)


async def secure_link(link, delegate, report, *, followup=False):
    """Use normal Classic authentication on each connection, including a new ACL."""
    label = "followup_" if followup else ""
    if not link.authenticated:
        await link.authenticate()
    if not (delegate.approved and link.authenticated):
        report(label + "authentication_incomplete")
        return False
    report(label + "authenticated")
    if not link.is_encrypted:
        await link.encrypt()
    if not link.is_encrypted:
        report(label + "encryption_incomplete")
        return False
    report(label + "encrypted")
    return True


async def listen_for_guest(local, address, delegate, report, trials=None):
    """Accept only pages from the same manually approved software controller."""
    if not delegate.approved:
        return
    pending = asyncio.create_task(local.accept(address, timeout=None))
    try:
        # With an Address, Bumble registers the pending page on its first turn.
        await asyncio.sleep(0)
        if pending.done():
            pending.result()
        if not delegate.approved:
            return
        await local.set_connectable(True)
        report("listening")
        while True:
            try:
                link = await pending
            except Exception as error:
                # Device.accept can fail after a matching page, before an ACL
                # exists. Only a transient Classic establishment timeout lets
                # us wait for another page from that same approved peer.
                from bumble import core, hci
                if not (isinstance(error, core.ConnectionError)
                        and delegate.approved is True and error.peer_address == address
                        and error.transport == core.PhysicalTransport.BR_EDR
                        and error.error_namespace == "hci"
                        and error.error_code in (hci.HCI_PAGE_TIMEOUT_ERROR,
                                                 hci.HCI_CONNECTION_TIMEOUT_ERROR,
                                                 hci.HCI_CONNECTION_ACCEPT_TIMEOUT_ERROR)):
                    raise
                report("followup_incomplete")
                pending = asyncio.create_task(local.accept(address, timeout=None))
                continue
            if link.peer_address != address:
                raise ValueError("unexpected private connection")
            report("followup_connected")
            pending = asyncio.create_task(local.accept(address, timeout=None))
            link.on(link.EVENT_DISCONNECTION, lambda *_: report("followup_disconnected"))
            try:
                if trials is not None:
                    await trials.stop()
                if await secure_link(link, delegate, report, followup=True) and trials is not None:
                    trials.start(link)
            except asyncio.CancelledError:
                if asyncio.current_task().cancelling():
                    raise
                report("followup_interrupted")
            except Exception:
                report("followup_incomplete")
    finally:
        pending.cancel()
        await asyncio.gather(pending, return_exceptions=True)


class _HfTrials:
    """One optional AG attempt per ACL. A14 gets first choice of setup direction."""

    def __init__(self, bus, local, delegate, report, gateway, iap=None):
        from bumble import rfcomm, sdp

        self.bus, self.local, self.delegate = bus, local, delegate
        self.report, self.gateway = report, gateway
        self.iap = iap
        self.link = self.guest = self.task = None
        self.psms = (sdp.SDP_PSM, rfcomm.RFCOMM_PSM)
        self.endpoints = [local.l2cap_channel_manager.servers[psm] for psm in self.psms]
        for endpoint in self.endpoints:
            endpoint.on(endpoint.EVENT_CONNECTION, self.incoming)

    def incoming(self, channel):
        link = channel.connection
        if (self.local.connections.get(link.handle) is not link
                or bytes(link.peer_address) != self.bus.scan.target):
            return
        # Remember even short guest queries during encryption. Once the DLC
        # belongs to the AG, further browsing must not interrupt its negotiation.
        self.guest = link
        if (self.link is link and self.task is not None and not self.attached
                and not self.task.done() and not self.task.cancelling()):
            # The setup coroutine can still run before cancellation is delivered.
            self.link = None
            self.report("hf_yield")
            self.task.cancel()

    def start(self, link):
        import bench_hf_client

        def current(candidate):
            return (candidate is link and self.link is link and self.delegate.approved is True
                    and link.authenticated is True and link.is_encrypted is True
                    and self.local.connections.get(link.handle) is link
                    and bytes(link.peer_address) == self.bus.scan.target)

        def attach(candidate, number, dlc):
            if not current(candidate) or self.guest is link:
                return False
            self.attached = self.gateway.accept_outbound(candidate, number, dlc) is True
            return self.attached

        self.link, self.attached = link, False
        if not current(link):
            self.report("hf_unavailable")
            return
        channels = self.local.l2cap_channel_manager.channels.get(link.handle, {})
        if self.guest is link or any(ch.psm in self.psms for ch in channels.values()):
            self.report("hf_yield")
            return
        self.task = asyncio.create_task(bench_hf_client.run(
            link, authorize=current, on_dlc=attach, report=self.report,
            on_mux=self.iap.bind_initiator if self.iap is not None else None))

    async def stop(self):
        self.link = None
        if self.task is not None:
            if not self.task.done() and not self.task.cancelling():
                self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)
            self.task = None

    async def close(self):
        for endpoint in self.endpoints:
            endpoint.remove_listener(endpoint.EVENT_CONNECTION, self.incoming)
        await self.stop()


async def exercise(bus, local, delegate, report, gateway=None, iap=None):
    await bus.scan.ready.wait()
    report("guest_discoverable")
    address = await find_guest(local, bus.scan)
    if address is None:
        report("inquiry_miss")
        return
    report("guest_found")
    link = await local.connect_classic(address)
    link.on(link.EVENT_DISCONNECTION, lambda *_: report("disconnected"))
    report("connected")
    await serve_approved(bus, local, link, delegate, report, gateway, iap)


async def serve_approved(bus, local, link, delegate, report, gateway=None, iap=None):
    trials = _HfTrials(bus, local, delegate, report, gateway, iap) if gateway is not None else None
    try:
        try:
            if not await secure_link(link, delegate, report):
                return
        except asyncio.CancelledError:
            if asyncio.current_task().cancelling():
                raise
            report("initial_interrupted")
            return
        except Exception:
            if not delegate.requested or delegate.approved:
                report("authentication_incomplete")
            return
        if trials is not None:
            trials.start(link)
        await listen_for_guest(local, link.peer_address, delegate, report, trials)
    finally:
        if trials is not None:
            await trials.close()


def _require_projection_mode(bus, check, compare, initiate_hf, local_iap, paired, capabilities):
    if (check or not callable(compare) or initiate_hf is not True or bus.two_acl is not True
            or local_iap or paired or capabilities):
        raise ValueError("projection requires a dedicated manual comparison")


async def session(bus, report, check, compare, initiate_hf=False, local_iap=False,
                  paired_first_request=False, capabilities=False, projection_socket=None):
    phone = None
    if projection_socket is not None:
        _require_projection_mode(bus, check, compare, initiate_hf, local_iap,
                                 paired_first_request, capabilities)
        if __package__:
            from .projection_stream import ProjectionStream
        else:
            from projection_stream import ProjectionStream
        phone = ProjectionStream(projection_socket)
    elif capabilities:
        if (capabilities is not True or paired_first_request or local_iap or check
                or not initiate_hf or compare is None or not bus.two_acl):
            raise ValueError("capability query requires an isolated virtual comparison")
        from bench_capabilities import VirtualCapabilities
        phone = VirtualCapabilities()
    elif paired_first_request:
        from paired_first_request import FirstRequest
        phone = FirstRequest()
    try:
        local, delegate, gateway, iap = make_device(bus, report, compare, local_iap=local_iap,
                                                   phone=phone)
    except BaseException:
        if projection_socket is not None:
            projection_socket.close()
        raise
    async with AsyncExitStack() as cleanup:
        cleanup.push_async_callback(local.power_off)
        if paired_first_request or projection_socket is not None:
            cleanup.push_async_callback(phone.wait_closed)
        cleanup.callback(gateway.close)
        if iap is not None:
            cleanup.callback(iap.close)
        if projection_socket is not None:
            phone.start()
        await asyncio.wait_for(bus.credits[1].wait(), 10)
        report("controller_ready")
        await asyncio.wait_for(local.power_on(), 15)
        report("host_ready")
        if not check:
            await exercise(bus, local, delegate, report, gateway if initiate_hf else None, iap)


async def run(bus, report, *, check=False, compare=None, initiate_hf=False, local_iap=False,
              paired_first_request=False, capabilities=False, projection_socket=None):
    if projection_socket is not None:
        _require_projection_mode(bus, check, compare, initiate_hf, local_iap,
                                 paired_first_request, capabilities)
    if initiate_hf and (check or compare is None):
        raise ValueError("outgoing HF needs manual confirmation")
    if local_iap and not initiate_hf:
        raise ValueError("virtual iAP requires a manual hands-free comparison")
    if type(capabilities) is not bool or (capabilities and (
            not initiate_hf or local_iap or paired_first_request or not bus.two_acl)):
        raise ValueError("virtual capability query needs its own two-buffer comparison")
    if type(paired_first_request) is not bool or (paired_first_request and (
            not initiate_hf or local_iap or not bus.two_acl)):
        raise ValueError("paired check requires an exclusive two-buffer manual comparison")
    asyncio.get_running_loop().set_exception_handler(lambda *_: report("callback_error"))
    async with bus:
        task = asyncio.create_task(session(bus, report, check, compare, initiate_hf,
                                           local_iap, paired_first_request, capabilities,
                                           projection_socket))
        try:
            while True:
                done, _ = await asyncio.wait(bus.tasks + ([task] if task else []),
                                             return_when=asyncio.FIRST_COMPLETED)
                finished = [reader for reader in bus.tasks if reader in done]
                for reader in finished:
                    reader.result()
                if finished:
                    return
                if task is not None and task in done:
                    if check:
                        task.result()
                        return
                    # The guest UART must outlive the independent test peer.
                    # Disconnect in Bumble can cancel the peer coroutine.
                    if task.cancelled():
                        report("peer_interrupted")
                    elif isinstance(task.exception(), TimeoutError):
                        report("timeout_unknown")
                    elif task.exception() is not None:
                        report("peer_error")
                    task = None
        finally:
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)


def _projection_handle(args):
    if "--projection-stream" not in args:
        return None
    if (len(args) != 4 or args[:3] != ["--compare-iap", "--two-acl", "--projection-stream"]
            or not args[3].isascii() or not args[3].isdecimal() or len(args[3]) > 20
            or not 2 < int(args[3]) < (1 << 64)):
        raise ValueError("invalid projection mode")
    return int(args[3])


def main():
    # Keep third-party diagnostics (including addresses and HCI payloads)
    # off both the protocol pipe and the single fixed-event status channel.
    logging.disable(logging.CRITICAL)
    status = os.fdopen(os.dup(2), "wb", buffering=0)
    uart = os.fdopen(os.dup(1), "wb")
    with open(os.devnull, "wb") as null:
        os.dup2(null.fileno(), 2)
        os.dup2(null.fileno(), 1)

    def report(event):
        status.write(("GR86_BENCH " + event + "=1\n").encode("ascii"))

    try:
        args = sys.argv[1:]
        auto_virtual = "--auto-virtual-pair" in args
        if auto_virtual:
            args.remove("--auto-virtual-pair")
        handle = _projection_handle(args)
        if handle is not None:
            args = args[:2]
        comparisons = ("--compare", "--compare-hfp", "--compare-iap", "--compare-capabilities")
        capabilities = args == ["--compare-capabilities", "--two-acl"]
        if "--compare-capabilities" in args and not capabilities:
            return 2
        paired = args == ["--compare-iap", "--two-acl", "--paired-first-request"]
        if paired:
            args = args[:-1]
            sys.path.insert(0, str(Path(__file__).absolute().parents[1]))
        two_acl = len(args) == 2 and args[0] in comparisons and args[1] == "--two-acl"
        if auto_virtual and args != ["--compare-iap", "--two-acl"]:
            return 2
        if (not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode
                or (not two_acl and (len(args) != 1 or args[0] not in ("--check", "--decline", *comparisons)))):
            return 2
        sys.path.insert(0, str(Path(__file__).absolute().parent))
        from bench_pipe import Bus, ROOT, verify_stack
        from runtime import controller_command
        from stage_controller import _reserve
        sys.path.insert(0, str(verify_stack()))
        if sys.argv[1] == "--check":
            with _reserve(ROOT / "tmp/qemu_slot.lock"):
                asyncio.run(run(Bus(controller_command, None, None), report, check=True))
        else:
            if not (ROOT / "tmp/qemu_slot.lock").is_file():
                return 2
            manual = None
            if sys.argv[1] in comparisons:
                from bench_confirm import compare
                manual = auto_virtual_compare if auto_virtual else compare
            stream = nullcontext()
            if handle is not None:
                import socket
                stream = socket.socket(fileno=handle)
            with stream as endpoint:
                if endpoint is not None:
                    endpoint.set_inheritable(False)
                asyncio.run(run(Bus(controller_command, sys.stdin.buffer, uart, report=report,
                                    two_acl=two_acl), report,
                                compare=manual, initiate_hf=args[0] in ("--compare-hfp", "--compare-iap",
                                                                       "--compare-capabilities"),
                                local_iap=args[0] == "--compare-iap" and not paired and endpoint is None,
                                paired_first_request=paired, capabilities=capabilities,
                                projection_socket=endpoint))
        report("stopped")
        return 0
    except TimeoutError:
        report("timeout_unknown")
    except Exception as exc:
        label = type(exc).__name__
        kind = {"HCI_Error": "controller_error", "InvalidPacketError": "invalid_packet",
                "ValueError": "format_error", "IncompleteReadError": "closed_pipe",
                "AttributeError": "api_error", "TypeError": "api_error",
                "ImportError": "import_error", "ModuleNotFoundError": "import_error",
                "OSError": "transport_error"}.get(label, "error")
        report(kind)
    return 1


if __name__ == "__main__":
    sys.exit(main())
