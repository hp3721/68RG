"""Read-only MediaTek RZ616 Wi-Fi Direct GO channel diagnostic probe.

The installed mtkwl6ex.sys (3.3.0.0411) dispatches IOCTL 0x00170002 and
subquery 0xFFFCF102 to its WFD status formatter. This tool makes at most one
query and prints selected fields; it never writes device or registry settings.
Default invocation is inert and only checks the exact installed driver hash.
"""

import argparse
import ctypes
from ctypes import wintypes
import hashlib
from pathlib import Path
import re


DRIVER = Path(r"C:\Windows\System32\drivers\mtkwl6ex.sys")
EXPECTED_SHA256 = "5b98a61820cc84d7dcbed2e54cbc30ce272d98520b91a7f2d2f0867ac51fdb26"
DEVICE = r"\\.\MTKWLAN"
IOCTL_WFD_REPORT = 0x00170002
QUERY_WFD_REPORT = 0xFFFCF102
OUTPUT_CAP = 4096


def check_driver():
    digest = hashlib.sha256(DRIVER.read_bytes()).hexdigest()
    if digest != EXPECTED_SHA256:
        raise RuntimeError("installed MediaTek driver differs from reviewed binary")
    return digest[:16]


def query_once():
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.DeviceIoControl.argtypes = (
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
        wintypes.LPVOID, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID)
    kernel32.DeviceIoControl.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.CloseHandle.restype = wintypes.BOOL

    # Access 0 is sufficient for this FILE_ANY_ACCESS IOCTL. The kernel
    # applies the driver's ACL; no write handle or device state is requested.
    handle = kernel32.CreateFileW(DEVICE, 0, 0x3, None, 3, 0, None)
    if handle == wintypes.HANDLE(-1).value:
        raise OSError(ctypes.get_last_error(), "MTKWLAN open failed")
    try:
        request = wintypes.DWORD(QUERY_WFD_REPORT)
        result = ctypes.create_string_buffer(OUTPUT_CAP)
        returned = wintypes.DWORD()
        ok = kernel32.DeviceIoControl(
            handle, IOCTL_WFD_REPORT, ctypes.byref(request), ctypes.sizeof(request),
            result, OUTPUT_CAP, ctypes.byref(returned), None)
        if not ok:
            raise OSError(ctypes.get_last_error(), "WFD report query failed")
        if returned.value > OUTPUT_CAP:
            raise RuntimeError("driver returned more than output capacity")
        return result.raw[:returned.value]
    finally:
        kernel32.CloseHandle(handle)


def summarize(raw):
    report = raw.decode("ascii", errors="replace")
    values = {}
    for label in ("Listen Channel", "GO Stauts", "Port Type",
                  "GroupOpChannel", "GO SSID", "GO BandWidth"):
        match = re.search(r"^" + re.escape(label) + r"\s*:\s*([^\r\n]{0,127})",
                          report, re.MULTILINE)
        if match:
            values[label] = match.group(1).strip()
    return values


def validated_go_channel(raw, expected_ssid):
    """Accept only a unique active GO report for this exact owned AP."""
    if not isinstance(raw, bytes) or not 0 < len(raw) <= OUTPUT_CAP:
        raise ValueError("MediaTek report length is invalid")
    if not isinstance(expected_ssid, str) or not expected_ssid:
        raise ValueError("expected AP identity is missing")
    report = raw.decode("ascii", errors="strict")

    def one(label):
        matches = re.findall(
            r"^" + re.escape(label) + r"[ \t]*:[ \t]*([^\r\n\x00]{0,127})",
            report, re.MULTILINE)
        if len(matches) != 1:
            raise ValueError(f"MediaTek {label} field is missing or ambiguous")
        return matches[0].strip()

    if one("GO Stauts") != "1" or one("Port Type") != "4[WFD_GO]":
        raise ValueError("MediaTek report does not describe an active GO")
    if one("GO SSID") != expected_ssid:
        raise ValueError("MediaTek report GO does not match the owned AP")
    text_channel = one("GroupOpChannel")
    if not re.fullmatch(r"[0-9]{1,3}", text_channel):
        raise ValueError("MediaTek GO channel is malformed")
    channel = int(text_channel)
    if not 1 <= channel <= 196:
        raise ValueError("MediaTek GO channel is outside 1..196")
    return channel


def associated_go_clients(raw, expected_ssid, expected_channel):
    """Read the active GO's association count without exposing station IDs."""
    if validated_go_channel(raw, expected_ssid) != expected_channel:
        raise ValueError("MediaTek GO channel changed before client check")
    report = raw.decode("ascii", errors="strict")
    matches = re.findall(r"^Connected STA/GC # [ \t]*([0-9]{1,2})\r?$",
                         report, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError("MediaTek GO client count is missing or ambiguous")
    return int(matches[0])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live-read-only", action="store_true",
                        help="issue one reviewed WFD status query")
    args = parser.parse_args()
    print("installed_driver_sha256_prefix=" + check_driver())
    if not args.live_read_only:
        print("query=skipped")
        return
    raw = query_once()
    fields = summarize(raw)
    print(f"query=ok bytes={len(raw)} fields={len(fields)}")
    for key, value in fields.items():
        print(f"{key}={value}")


if __name__ == "__main__":
    main()
