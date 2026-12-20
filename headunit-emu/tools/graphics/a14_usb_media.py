"""Two private USB enumeration disks for the A14 emulator, with no mount or guest I/O.

Call create_usb_media() once per run. The caller supplies the qemu-xhci device,
owns the disposable directory, and chooses whether to launch QEMU at all.
"""

from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import tempfile


_ROOT = Path(__file__).resolve().parents[2]
_PREFIX = "a14-usb-media."
_SECTOR = 512
_FIRST_LBA = 1
_RESERVED = 32
# One sector per cluster, the FAT32 minimum, plus the two reserved FAT entries.
_CLUSTERS = 65_525
_FAT_SECTORS = ((_CLUSTERS + 2) * 4 + _SECTOR - 1) // _SECTOR
_VOLUME_SECTORS = _RESERVED + 2 * _FAT_SECTORS + _CLUSTERS
_DISK_BYTES = (_FIRST_LBA + _VOLUME_SECTORS) * _SECTOR
_HEADS, _TRACK = 255, 63


def _check_directory(path: Path) -> None:
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError("USB fixture directory must be local and unlinked")


def _parent() -> Path:
    folder = _ROOT
    for part in ("tmp", "qnx-linux-vmvga-runs"):
        folder = folder / part
        folder.mkdir(exist_ok=True)
        _check_directory(folder)
    return folder


def _chs(lba: int) -> bytes:
    track, sector = divmod(lba, _TRACK)
    cylinder, head = divmod(track, _HEADS)
    return bytes((head, (sector + 1) | ((cylinder >> 2) & 0xC0), cylinder & 0xFF))


def _volume_header(label: bytes, disk_id: int) -> bytes:
    # Inactive FAT32-LBA partition. Both MBR and FAT bootstrap areas stay zero.
    mbr = bytearray(_SECTOR)
    struct.pack_into("<I", mbr, 440, disk_id)
    struct.pack_into("<B3sB3sII", mbr, 446, 0, _chs(_FIRST_LBA), 0x0C,
                     _chs(_FIRST_LBA + _VOLUME_SECTORS - 1), _FIRST_LBA, _VOLUME_SECTORS)
    mbr[510:] = b"\x55\xaa"

    bpb = bytearray(_SECTOR)
    bpb[:11] = b"\xeb\x58\x90GR86FAT "
    struct.pack_into("<HBHBHHBHHHII", bpb, 11, _SECTOR, 1, _RESERVED, 2, 0, 0,
                     0xF8, 0, _TRACK, _HEADS, _FIRST_LBA, _VOLUME_SECTORS)
    struct.pack_into("<IHHIHH", bpb, 36, _FAT_SECTORS, 0, 0, 2, 1, 6)
    struct.pack_into("<BBBI11s8s", bpb, 64, 0x80, 0, 0x29, disk_id, label, b"FAT32   ")
    bpb[510:] = b"\x55\xaa"

    info = bytearray(_SECTOR)
    struct.pack_into("<I", info, 0, 0x41615252)
    struct.pack_into("<III", info, 484, 0x61417272, _CLUSTERS - 2, 4)
    struct.pack_into("<I", info, 508, 0xAA550000)
    reserved = bytearray(_RESERVED * _SECTOR)
    for lba in (0, 6):
        reserved[lba * _SECTOR:(lba + 2) * _SECTOR] = bpb + info
    return mbr + reserved


def _write_disk(stream, label: bytes, name: bytes, disk_id: int) -> None:
    marker = label + b"\r\n"
    label = label.ljust(11)
    stream.write(_volume_header(label, disk_id))
    # Clusters 2 and 3 each terminate immediately (root, then one text file).
    fat = struct.pack("<IIII", 0x0FFFFFF8, 0x0FFFFFFF, 0x0FFFFFFF, 0x0FFFFFFF)
    for _ in range(2):
        stream.write(fat.ljust(_FAT_SECTORS * _SECTOR, b"\0"))
    root = bytearray(_SECTOR)
    root[:12] = label + b"\x08"
    root[32:44] = name.ljust(8) + b"TXT\x20"
    for offset in (16, 18, 24):  # consistent DOS date, 2024-01-01
        struct.pack_into("<H", root, 32 + offset, 0x5821)
    struct.pack_into("<HI", root, 32 + 26, 3, len(marker))
    stream.write(root)
    stream.write(marker)
    stream.truncate(_DISK_BYTES)


def _file_identity(path: Path) -> tuple[int, int]:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT or
            info.st_size != _DISK_BYTES):
        raise ValueError("expected a single private USB fixture file")
    return info.st_dev, info.st_ino


@dataclass(frozen=True)
class UsbMedia:
    """Use create_usb_media() to allocate a fresh source and sink."""

    directory: Path
    _files: tuple[tuple[int, int], ...] = field(repr=False)

    @property
    def source(self) -> Path:
        return self.directory / "source.img"

    @property
    def sink(self) -> Path:
        return self.directory / "sink.img"

    def qemu_args(self, xhci_id: str = "xhci", *, docker: bool = False,
                  ports: tuple[int, int] | None = (2, 3),
                  writable_sink: bool = False) -> list[str]:
        """Return argv only. The supplied controller owns the bus <xhci_id>.0.

        Default ports leave 1 for the tablet. None requests auto-placement.
        Docker uses the paired runner's existing /opt/out bind mount.
        """
        if not isinstance(xhci_id, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,62}", xhci_id):
            raise ValueError("invalid xHCI controller id")
        if type(docker) is not bool or type(writable_sink) is not bool:
            raise ValueError("USB fixture switches must be booleans")
        if ports is not None and (
                not isinstance(ports, tuple) or len(ports) != 2 or
                any(type(p) is not int or not 1 <= p <= 4 for p in ports) or ports[0] == ports[1]):
            raise ValueError("expected two distinct default xHCI ports or None")
        suffix = self.directory.name.removeprefix(_PREFIX)
        if (self.directory.parent != _parent() or not self.directory.name.startswith(_PREFIX) or
                not re.fullmatch(r"[a-z0-9_]{8}", suffix)):
            raise ValueError("unexpected USB fixture location")
        _check_directory(self.directory)
        if tuple(map(_file_identity, (self.source, self.sink))) != self._files:
            raise ValueError("USB fixture files changed")
        directory = PurePosixPath("/opt/out", self.directory.name) if docker else self.directory
        args = []
        for i, (role, path) in enumerate((("src", self.source), ("dst", self.sink))):
            drive = f"gr86_{suffix}_{role}_disk"
            device = f"gr86_{suffix}_{role}_usb"
            if xhci_id in (drive, device):
                raise ValueError("controller id collides with USB fixture")
            filename = str(directory / path.name).replace(",", ",,")
            readonly = "off" if i == 1 and writable_sink else "on"
            port = "" if ports is None else f",port={ports[i]}"
            args += [
                "-drive", f"if=none,id={drive},format=raw,readonly={readonly},file={filename}",
                "-device", f"usb-storage,id={device},drive={drive},removable=on,bus={xhci_id}.0{port}",
            ]
        return args


def create_usb_media() -> UsbMedia:
    """Create only two fixed marker disks in a new workspace run directory."""
    directory = Path(tempfile.mkdtemp(prefix=_PREFIX, dir=_parent()))
    created = []
    try:
        for filename, label, name, disk_id in (
                ("source.img", b"GR86SRC", b"SOURCE", 1),
                ("sink.img", b"GR86DST", b"SINK", 2)):
            path = directory / filename
            with path.open("xb") as stream:
                created.append(path)
                _write_disk(stream, label, name, disk_id)
        return UsbMedia(directory, tuple(map(_file_identity, created)))
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        directory.rmdir()
        raise
