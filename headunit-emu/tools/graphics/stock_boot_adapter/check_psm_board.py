"""Offline verifier for the private A14 FHI/VMware/ES1370/virtio PSM board.

Read ELF metadata, relocations and the exact tables used by Manifest.
No target code, external disassembler, loader or guest is invoked.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import error as StructError, iter_unpack, unpack_from
import sys
from typing import NamedTuple


EXTRACTS = Path(__file__).resolve().parents[3] / "tmp/a14/disassembly"
CALLER = "16458-psm-67e23cc688.elf"
ORIGINAL = "16687-libPSM_Manifest.so-5b60c1d651.elf"
CALLER_HASH = "67e23cc68899802db1326ed439f5ec05ed75d3c25642de7455b7f68cbaccb6de"
ORIGINAL_HASH = "5b60c1d651d921a08f02c6a6726f9453cb2cf58ff894984ad3cfe1f17d1db099"
STOCK_TABLE = "4c3fe364506b16452434a82c5fc87eccbee80dc4cf10525058e5372c1255be0d"
BOARD_TABLE = "a373b2657ab1c36caab9f96313b613d709a33aa9f45f0e81cae91ace28c6acfe"
SONAME = "libPSM_Manifest.so.1"
ACCESSOR = "_ZN8Manifest15GetManifestDataEv"
REQUIRED = {"_ZN8ManifestC1Ev", "_ZN8ManifestD1Ev", ACCESSOR}
BOARD = {
    0: ("procnto-smp-instr-safety", "procnto-smp-instr -h"),
    1: ("pci-server", "pci-server --bus-scan-limit=0 --aspace-enable"),
    3: ("drm-intel-gp12-gvtg", "gpu_drv"),
    6: ("devc-pty", "devc-pty"),
    12: ("screen", "gpuhighpri1 -c /dev/shmem/loaderfat/vmware/graphics-dual.conf"),
    21: ("io-audio", "/sbin/io-audio -c /dev/shmem/loaderfat/audio/es1370.cfg"),
    22: ("io-pkt-v6-hc", "io-pkt-v6-hc -ptcpip stacksize=8192"),
}


class InvalidBoard(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise InvalidBoard(message)


def string_at(table, offset):
    end = table.find(b"\0", offset)
    require(0 <= offset <= end, "unterminated string")
    return table[offset:end].decode("ascii")


class Symbol(NamedTuple):
    name: str
    info: int
    index: int
    value: int
    size: int


class Elf:
    """The stripped reference images retain PT_DYNAMIC but lack usable sections."""
    def __init__(self, data):
        self.data = data
        require(data[:6] == b"\x7fELF\x02\x01" and unpack_from("<HH", data, 16) == (3, 62),
                "expected x86-64 ELF shared object")
        offset = unpack_from("<Q", data, 32)[0]
        size, count = unpack_from("<HH", data, 54)
        require(size == 56 and 0 < count < 64, "program headers")
        segments = [unpack_from("<IIQQQQQQ", data, offset + size * i) for i in range(count)]
        self.loads = [s for s in segments if s[0] == 1]
        self.relro = [(s[3], s[3] + s[5]) for s in segments if s[0] == 0x6474e552]
        dynamic, = [s for s in segments if s[0] == 2]
        entries = list(iter_unpack("<QQ", self.bytes(dynamic[3], dynamic[5])))
        tags = dict(entries)
        strings = self.bytes(tags[5], tags[10])
        self.needed = [string_at(strings, n) for tag, n in entries if tag == 1]
        self.soname = string_at(strings, tags[14]) if 14 in tags else None
        # In all three A14/QNX 7.0 images dynstr immediately follows dynsym.
        length = tags[5] - tags[6]
        require(tags[11] == 24 and 0 < length <= 65536 and length % 24 == 0,
                "dynamic symbol layout")
        self.dynamic = list(self.symbols(self.bytes(tags[6], length), strings))
        self.exports = {s.name: s for s in self.dynamic if s.index and s.name}
        self.imports = {s.name for s in self.dynamic if not s.index and s.name}
        require(tags[9] == 24, "expected ELF64 RELA")
        self.reloc = {}
        for address, info, addend in iter_unpack("<QQq", self.bytes(tags[7], tags[8])):
            require(address not in self.reloc, "ambiguous relocation")
            self.reloc[address] = (info, addend)

    def bytes(self, address, size):
        for _, _, offset, start, _, length, _, _ in self.loads:
            if start <= address <= address + size <= start + length:
                first = offset + address - start
                require(first + size <= len(self.data), "truncated load segment")
                return self.data[first:first + size]
        raise InvalidBoard("unmapped declaration")

    @staticmethod
    def symbols(raw, strings):
        for name, info, _, index, va, size in iter_unpack("<IBBHQQ", raw):
            yield Symbol(string_at(strings, name), info, index, va, size)

    def locals(self):
        offset = unpack_from("<Q", self.data, 40)[0]
        size, count = unpack_from("<HH", self.data, 58)
        require(size == 64 and 0 < count < 512, "use the unstripped board")
        sections = [unpack_from("<IIQQQQIIQQ", self.data, offset + size*i) for i in range(count)]
        syms, = [s for s in sections if s[1] == 2]
        strings = sections[syms[6]]

        def section(s):
            require(s[4] + s[5] <= len(self.data), "truncated section")
            return self.data[s[4]:s[4]+s[5]]

        return {s.name: s for s in self.symbols(section(syms), section(strings))
                if s.info == 1 and s.index and s.name}

    def pointer(self, address):
        require(any(lo <= address and address + 8 <= hi for lo, hi in self.relro),
                "mutable board pointer")
        info, target = self.reloc[address]
        require(info == 8 and unpack_from("<Q", self.bytes(address, 8))[0] == target,
                "nonlocal or inconsistent board relocation")
        return target

    def text(self, address):
        target = self.pointer(address)
        for _, flags, offset, start, _, length, _, _ in self.loads:
            if start <= target < start + length and not flags & 2:
                raw = self.bytes(target, min(513, start + length - target))
                return string_at(raw, 0)
        raise InvalidBoard("missing constant string")


def check_abi(module, stock, caller):
    uses = {name for name in caller.imports if name.startswith("_ZN8Manifest")}
    require(uses == REQUIRED and SONAME in caller.needed and "libc++.so.1" in caller.needed,
            "stock caller ABI")
    require(module.soname == stock.soname == SONAME and module.needed == stock.needed,
            "SONAME or dependencies")
    names = {name for name in stock.exports if name.startswith("_ZN8Manifest")}
    require(REQUIRED <= names and all(module.exports[n].info == stock.exports[n].info
                                     for n in names), "manifest exports")
    for image in (stock, module):
        get = image.exports[ACCESSOR]
        require(image.bytes(get.value, get.size) == b"\x48\x8d\x47\x08\xc3",
                "vector accessor must return this + 8")
        vtable = image.exports["_ZTV8Manifest"]
        require(vtable.size == 32 and not any(image.bytes(vtable.value, 8)), "vtable header")
        for i, name in enumerate(("_ZTI8Manifest", "_ZN8ManifestD1Ev", "_ZN8ManifestD0Ev"), 1):
            info, addend = image.reloc[vtable.value + i*8]
            require(info & 0xffffffff == 1 and addend == 0 and image.dynamic[info >> 32].name == name,
                    "vtable order")


def digest(table):
    encoded = json.dumps(table, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return sha256(encoded).hexdigest()


def check_table(module):
    objects = module.locals()

    def address(name, size):
        symbol = objects[name]
        require(symbol.size == size, "incorrect data size")
        return symbol.value

    profile = b"GR86 A14 emulator FHI VMware ES1370 virtio\0"
    require(module.bytes(address("gr86_psm_profile", len(profile)), len(profile)) == profile,
            "incorrect profile")
    layout = module.bytes(address("gr86_psm_layout", 64), 64)
    require(unpack_from("<16I", layout) ==
            (32, 96, 56, 24, 24, 56, 24, 0, 24, 32, 56, 80, 88, 0, 24, 32),
            "QNX libc++ layout")
    table = address("gr86_psm_board", 71 * 24)
    source = address("_ZN12_GLOBAL__N_1L10stock_rowsE", 71 * 56)
    selected, baseline = [], []
    for i in range(71):
        entry = table + 24*i
        original = module.pointer(entry)
        require(original == source + 56*i, "stock index or row ordering")
        chosen = module.pointer(entry + 8)
        require(unpack_from("<i", module.bytes(entry + 16, 4))[0] == 1, "dependency count")
        kind, selector = (unpack_from("<i", module.bytes(original + k, 4))[0] for k in (8, 48))
        name, command, third, dependency, reserved = (
            module.text(original + k) for k in (0, 16, 24, 32, 40))
        require(name == dependency and not third and not reserved and selector == (0 if i == 70 else 3),
                "dependency fields")
        deps = [[dependency, selector, reserved]]
        baseline.append([name, kind, command, third, deps])
        effective = module.text(chosen)
        if i in BOARD:
            require((name, effective) == BOARD[i] and kind == 1 and command != effective,
                    "expected hardware declaration")
        else:
            require(chosen == original + 16 and command == effective, "unapproved command change")
        selected.append([name, kind, effective, third, deps])

    require(digest(baseline) == STOCK_TABLE and digest(selected) == BOARD_TABLE,
            "declaration digest mismatch")
    require(len({r[0] for r in selected}) == len({r[2] for r in selected}) == 71 and
            Counter(r[1] for r in selected) == {1: 49, 2: 10, 3: 12}, "role coverage")


def verify(path):
    original = (EXTRACTS / ORIGINAL).read_bytes()
    caller = (EXTRACTS / CALLER).read_bytes()
    require(sha256(original).hexdigest() == ORIGINAL_HASH and sha256(caller).hexdigest() == CALLER_HASH,
            "unexpected A14 references")
    module = Elf(path.read_bytes())
    check_abi(module, Elf(original), Elf(caller))
    check_table(module)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: check_psm_board.py UNSTRIPPED_BOARD")
    try:
        verify(Path(sys.argv[1]))
    except InvalidBoard as exc:
        raise SystemExit("PSM board rejected: " + str(exc)) from None
    except (OSError, KeyError, IndexError, StructError, ValueError, OverflowError):
        raise SystemExit("PSM board rejected: missing or malformed ELF declarations") from None
    print("A14 PSM board verified: QNX libc++ ABI, 71 original roles, 7 command changes, "
          "all classes and recovery fields retained, table SHA-256 " + BOARD_TABLE)
