"""One owner-scoped asyncio loop shared by synchronous emulator adapters."""
import asyncio
from concurrent.futures import TimeoutError as FutureTimeout
import inspect
import threading
import weakref


class AdapterLoop:
    """Keep listeners alive while the synchronous owner advances."""

    _START_TIMEOUT = 2
    _STOP_TIMEOUT = 5

    def __init__(self):
        self.loop = None
        self.ready = threading.Event()
        self._gate = threading.Lock()
        self._closing = False
        self._failure = None
        # Older asyncio versions have no Task.cancelling(). Remember only
        # the timed-out calls still alive when shutdown begins.
        self._cancelled = None if hasattr(asyncio.Task, "cancelling") else weakref.WeakSet()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        if not self.ready.wait(self._START_TIMEOUT):
            try:
                self.close()
            except RuntimeError as exc:
                raise RuntimeError("adapter event loop did not start") from exc
            raise RuntimeError("adapter event loop did not start")
        if self._failure is not None:
            raise RuntimeError("adapter event loop did not start") from self._failure

    def _run(self):
        # Create and dispose of the Windows proactor on this same thread.
        # asyncio.run also finalizes async generators and the default executor.
        main = self._serve()
        try:
            asyncio.run(main)
        except BaseException as exc:
            main.close()  # Loop creation may have failed before the first await.
            self._failure = exc
        finally:
            with self._gate:
                self._closing = True
                self.ready.set()

    async def _serve(self):
        with self._gate:
            if self._closing:  # Startup timed out before the thread ran.
                return
            self.loop = asyncio.get_running_loop()
            self._stop = asyncio.Event()
            self.ready.set()
        await self._stop.wait()

        # A call timeout may already have started a coroutine's async cleanup.
        # A second cancel here would interrupt its finally block.
        pending = asyncio.all_tasks() - {asyncio.current_task()}
        for task in pending:
            cancelling = (task.cancelling() if self._cancelled is None
                          else task.get_coro() in self._cancelled)
            if not cancelling:
                task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

    def call(self, coro, timeout=10):
        try:
            with self._gate:
                if self._closing or threading.current_thread() is self.thread:
                    raise RuntimeError("adapter event loop unavailable for synchronous call")
                future = asyncio.run_coroutine_threadsafe(coro, self.loop)
        except BaseException:
            if inspect.iscoroutine(coro):
                coro.close()
            raise
        try:
            return future.result(timeout)
        except FutureTimeout:
            with self._gate:
                if not self._closing and future.cancel() and self._cancelled is not None:
                    self._cancelled.add(coro)
            raise

    def close(self):
        if threading.current_thread() is self.thread:
            raise RuntimeError("adapter event loop cannot join its owner thread")
        with self._gate:
            if not self._closing:
                self._closing = True
                if self.loop is not None and not self.loop.is_closed():
                    self.loop.call_soon_threadsafe(self._stop.set)
        self.thread.join(timeout=self._STOP_TIMEOUT)
        if self.thread.is_alive():
            raise RuntimeError("adapter event loop did not stop")
        if self._failure is not None:
            raise RuntimeError("adapter event loop failed") from self._failure
