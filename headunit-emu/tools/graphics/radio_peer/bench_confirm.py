"""Local manual numeric comparison for the two disposable virtual controllers."""

import asyncio
import ctypes
import sys
import threading


_WINDOWS = sys.platform == "win32"
_IDYES = 6
_WM_CLOSE = 0x0010
_FLAGS = 0x0003 | 0x0100 | 0x00010000  # Yes/No/Cancel, default No, foreground


def _win32():
    from ctypes import wintypes as w

    user = ctypes.WinDLL("user32", use_last_error=True)
    enum_proc = ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
    timer_proc = ctypes.WINFUNCTYPE(None, w.HWND, w.UINT, ctypes.c_size_t, w.DWORD)
    user.MessageBoxW.argtypes = (w.HWND, w.LPCWSTR, w.LPCWSTR, w.UINT)
    user.MessageBoxW.restype = ctypes.c_int
    user.SetTimer.argtypes = (w.HWND, ctypes.c_size_t, w.UINT, timer_proc)
    user.SetTimer.restype = ctypes.c_size_t
    user.KillTimer.argtypes = (w.HWND, ctypes.c_size_t)
    user.KillTimer.restype = w.BOOL
    user.EnumThreadWindows.argtypes = (w.DWORD, enum_proc, w.LPARAM)
    user.EnumThreadWindows.restype = w.BOOL
    user.PostMessageW.argtypes = (w.HWND, w.UINT, w.WPARAM, w.LPARAM)
    user.PostMessageW.restype = w.BOOL
    return user, enum_proc, timer_proc


def _prompt(number, stop):
    user, enum_proc, timer_proc = _win32()
    thread_id = threading.get_native_id()

    @enum_proc
    def dismiss(window, _):
        try:
            return bool(user.PostMessageW(window, _WM_CLOSE, 0, 0))
        except Exception:
            return False

    @timer_proc
    def check_cancel(*_):
        # The modal message loop runs this timer on our dedicated thread.
        # Only that thread's dialog can be dismissed, even with QEMU focused.
        if stop.is_set():
            try:
                user.EnumThreadWindows(thread_id, dismiss, 0)
            except Exception:
                pass

    timer = user.SetTimer(None, 0, 100, check_cancel)
    if not timer:
        return False
    try:
        if stop.is_set():
            return False
        result = user.MessageBoxW(
            None,
            "Does this number match the number on the GR86 A14 QEMU display?\n\n"
            f"{number:06d}\n\nChoose No if you cannot verify both numbers.",
            "GR86 virtual Bluetooth comparison",
            _FLAGS,
        )
    finally:
        cleaned = user.KillTimer(None, timer)
    return bool(cleaned) and result == _IDYES and not stop.is_set()


async def compare(number) -> bool:
    """Ask the user locally. Propagate task cancellation after requesting dismissal."""
    if not _WINDOWS or type(number) is not int or not 0 <= number <= 999999:
        return False

    loop = asyncio.get_running_loop()
    done = loop.create_future()
    stop = threading.Event()

    def finish(answer):
        if not done.done():
            done.set_result(answer)

    def worker():
        try:
            answer = _prompt(number, stop) is True
        except Exception:
            answer = False
        try:
            loop.call_soon_threadsafe(finish, answer)
        except RuntimeError:
            pass  # The caller already closed its loop.

    try:
        threading.Thread(target=worker, name="virtual-comparison", daemon=True).start()
    except Exception:
        return False
    try:
        return await asyncio.shield(done)
    except asyncio.CancelledError:
        stop.set()
        try:
            await asyncio.wait_for(done, timeout=1)
        except TimeoutError:
            pass
        raise
