"""Prepare the A14 VMware WFD adapter in a fresh private build directory."""
from hashlib import sha256
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
SOURCE = Path(__file__).with_name("proxy_shadow.c")
SOURCE_PIN = "2fd8a5c38a4d52eee14321aa06b8fa763a4b863bcffc6a988deb92a9ee916ab2"
CALL = """    result = call ? call(native_device[owner], width, height, format, usage,
                         count, images) : WFD_ERROR_NOT_SUPPORTED;"""
ADAPTED = """    /* A14 Intel CID windows request RGBA8888 with a high device flag.
     * The SDK VMware allocator accepts the base format. Preserve the public
     * request, buffer count, usage and real SDK allocation/lifetime. */
    WFDint sdk_format = format;
    if (owner == CID && width == 1600 && height == 480 &&
        format == 0x40000008 &&
        ((usage == 0x0c && count == 1) || (usage == 0x800 && count == 2))) {
        sdk_format = 8;
        proxy_log("GR86_DUAL_WFD cid_rgba usage=0x%x count=%d\\n", usage, count);
    }
    result = call ? call(native_device[owner], width, height, sdk_format, usage,
                         count, images) : WFD_ERROR_NOT_SUPPORTED;"""


def prepare(work):
    if (work.resolve() != work or work.parent != ROOT / "tmp" or
            not re.fullmatch(r"stock-boot-trace\.[A-Za-z0-9]{8}", work.name)):
        raise ValueError("expected a new local staging directory")
    data = SOURCE.read_bytes()
    if sha256(data).hexdigest() != SOURCE_PIN or data.count(CALL.encode()) != 1:
        raise ValueError("different WFD reference. Recheck the SDK call site.")
    with (work / "proxy_shadow.c").open("xb") as output:
        output.write(data)
    with (work / "proxy_cid.c").open("xb") as output:
        output.write(data.replace(CALL.encode(), ADAPTED.encode()))


if __name__ == "__main__":
    prepare(Path(sys.argv[1]))
