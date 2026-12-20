"""Check the pinned A14 PSM declarations without loading or running the library.

No argument verifies the stock table. Passing an existing private
tmp/stock-boot-trace.XXXXXXXX stage additionally creates psm_stock.inc.
The include is data only. No board selection or substitutions occur here.
"""
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
from struct import unpack_from
import sys
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[3]
REFERENCE = ROOT / "tmp/a14/disassembly/16687-libPSM_Manifest.so-5b60c1d651.elf"
LABELS = Path(__file__).with_name("psm_labels.h")
SOURCE_HASH = "5b60c1d651d921a08f02c6a6726f9453cb2cf58ff894984ad3cfe1f17d1db099"
TABLE_HASH = "4c3fe364506b16452434a82c5fc87eccbee80dc4cf10525058e5372c1255be0d"
INCLUDE_HASH = "67a5d58afaa792fb31e2934895156eea2bc1ff8faa6da527742d78489198622c"
OUTPUT = "psm_stock.inc"
COUNT = 71


class StockRow(NamedTuple):
    name: str
    kind: int
    command: str
    third: str
    dependency: str
    reserved: str
    selector: int


class VerificationError(ValueError):
    """Only constant diagnostics are suitable for this private input."""


def require(condition, message):
    if not condition:
        raise VerificationError(message)


def decode(source):
    """Read the straight-line C++ global initializer in this exact x86-64 ELF.

    The first PT_LOAD maps address to file offset directly. Only collect
    string constructors, 32-bit integer stores and dependency pointer stores.
    The private object is never linked, executed or copied to a work directory.
    """
    require(len(source) == 73832 and sha256(source).hexdigest() == SOURCE_HASH,
            "unexpected A14 manifest image")
    strings, words, pointers = {}, {}, {}
    zeroed = set()
    src = dest = length = pointer = None
    pc = 0x1102  # after push rbp, push rbx
    while pc < 0x7270:
        def rel(size):
            return pc + size + unpack_from("<i", source, pc + size - 4)[0]

        op = source[pc:pc + 3]
        if op == b"\x48\x8d\x35":  # lea rsi, literal
            src = rel(7)
            pc += 7
        elif op == b"\x48\x8d\x3d":  # lea rdi, object
            dest = rel(7)
            pc += 7
        elif op == b"\x48\x8d\x05":  # lea rax, dependency
            pointer = rel(7)
            pc += 7
        elif op == b"\x48\x89\x05":  # mov [row + 88], rax
            require(pointer is not None and rel(7) not in pointers, "dependency store")
            pointers[rel(7)] = pointer
            pointer = None
            pc += 7
        elif op == b"\x48\xc7\x05":  # string storage cleared before construction
            offset, value = unpack_from("<iI", source, pc + 3)
            address = pc + 11 + offset
            require(value == 0 and address not in zeroed, "string storage")
            zeroed.add(address)
            pc += 11
        elif op[:2] == b"\xc7\x05":  # mov [rip + displacement], imm32
            offset, value = unpack_from("<iI", source, pc + 2)
            address = pc + 10 + offset
            require(address not in words, "duplicate integer")
            words[address] = value
            pc += 10
        elif op[0] == 0xba:  # mov edx, character count
            length = unpack_from("<I", source, pc + 1)[0]
            pc += 5
        elif op[:2] == b"\x31\xd2":  # xor edx, edx
            length = 0
            pc += 2
        elif op[0] == 0xe8:
            target = rel(5)
            if target == 0x1020:  # std::__1::basic_string::__init(char const*, size_t)
                require(None not in (src, dest, length) and dest not in strings,
                        "incomplete string constructor")
                require(0xcf18 <= src <= src + length < 0xd980 and source[src + length] == 0,
                        "invalid string bounds")
                require({dest, dest + 8, dest + 16} <= zeroed, "string layout")
                strings[dest] = source[src:src + length].decode("ascii")
            else:
                require(target == 0x1010, "unexpected constructor call")  # __cxa_atexit
            src = dest = length = pointer = None
            pc += 5
        elif op == b"\x48\x8d\x15":  # destructor registration argument
            pc += 7
        elif op[:2] == b"\x31\xf6":  # xor esi, esi
            src = None
            pc += 2
        elif pc == 0x1115 and source[pc:pc + 4] == b"\x48\x83\xec\x18":
            pc += 4
        else:
            raise VerificationError("unexpected constructor instruction")

    require(pc == 0x7270 and len(zeroed) == 3 * (5 * COUNT + 8), "initializer size")
    rows = []
    for i in range(COUNT):
        base = 0x2110a0 + i * 96
        dep = pointers.pop(base + 88)
        # Each source dependency is a separate aligned one-element array.
        # The actual consumer stride is 56, the source placements are 64 apart.
        require(dep == 0x213cc0 - i * 64 and words.pop(base + 80) == 1,
                "unexpected dependency layout")
        rows.append(StockRow(strings.pop(base), words.pop(base + 24),
                             strings.pop(base + 32), strings.pop(base + 56),
                             strings.pop(dep), strings.pop(dep + 32), words.pop(dep + 24)))
    # Two unrelated four-string constant arrays precede the 71 initializations.
    require(not words and not pointers and set(strings) == set(range(0x213d00, 0x213dc0, 24)),
            "unaccounted initializer fields")
    return rows


def verify(rows):
    labels = LABELS.read_text(encoding="ascii").split("static const char *const psm_labels[] = {")
    require(len(labels) == 2, "missing role list")
    expected = re.findall(r'"([^"\n]+)"', labels[1].split("};", 1)[0])
    require(len(rows) == len(set(expected)) == COUNT and sorted(r.name for r in rows) == expected,
            "incomplete or duplicate role set")
    require(Counter(r.kind for r in rows) == {1: 49, 2: 10, 3: 12}, "unexpected class totals")
    require(len({r.command for r in rows}) == COUNT and sum(len(r.command) for r in rows) == 2081,
            "unexpected command totals")
    require(rows[-1].name == "mdp", "unexpected final role")
    canonical = []
    for i, row in enumerate(rows):
        require(re.fullmatch(r"[A-Za-z0-9_.-]+", row.name) and row.command
                and row.command.isascii() and row.command.isprintable() and len(row.command) <= 414,
                "invalid role or command")
        require(not row.third and not row.reserved and row.dependency == row.name
                and row.selector == (0 if i == COUNT - 1 else 3), "unexpected dependency fields")
        canonical.append([row.name, row.kind, row.command, row.third,
                          [[row.dependency, row.selector, row.reserved]]])
    encoded = json.dumps(canonical, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    require(sha256(encoded).hexdigest() == TABLE_HASH, "stock declaration digest mismatch")


def initializer(rows):
    verify(rows)
    # Flat transport order. The consuming QNX Dependency has selector BEFORE reserved.
    lines = ["static const StockRow stock_rows[] = {"]
    for row in rows:
        fields = [json.dumps(value, ensure_ascii=True).replace("?", "\\?") for value in row]
        lines.append("    {" + ", ".join(fields) + "},")
    lines.append("};")
    result = ("\n".join(lines) + "\n").encode("ascii")
    require(sha256(result).hexdigest() == INCLUDE_HASH, "C++ initializer digest mismatch")
    return result


def stage_name(path):
    directory = Path(path)
    parent = ROOT / "tmp"
    require(re.fullmatch(r"stock-boot-trace\.[A-Za-z0-9]{8}", directory.name)
            and directory.absolute().parent == parent, "invalid stage directory")
    for item in (parent, parent / directory.name):
        info = item.lstat()
        reparse = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        require(stat.S_ISDIR(info.st_mode) and not reparse, "invalid stage type")
    return directory.name


def write_private(path, contents):
    name = stage_name(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    if os.name == "posix":
        # Pin both directories while creating the file. Never follow a supplied link.
        dflags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        parent = os.open(ROOT / "tmp", dflags)
        try:
            directory = os.open(name, dflags, dir_fd=parent)
            try:
                fd = os.open(OUTPUT, flags | os.O_NOFOLLOW, 0o600, dir_fd=directory)
            finally:
                os.close(directory)
        finally:
            os.close(parent)
    else:
        fd = os.open(ROOT / "tmp" / name / OUTPUT, flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(contents)


def main(args):
    if len(args) > 1:
        raise SystemExit("usage: read_psm_board.py [PRIVATE_STAGE_DIRECTORY]")
    try:
        rows = decode(REFERENCE.read_bytes())
        contents = initializer(rows)
        if args:
            write_private(args[0], contents)
    except VerificationError as exc:
        raise SystemExit("PSM verification failed: " + str(exc)) from None
    except (OSError, ValueError, KeyError, TypeError):
        # Never log source data, file contents, user arguments or individual commands.
        raise SystemExit("PSM input or private output unavailable") from None
    print("A14 PSM verified: 71 roles, classes 49/10/12, 71 original commands, "
          "71 self-dependencies, stock SHA-256 " + TABLE_HASH)


if __name__ == "__main__":
    main(sys.argv[1:])
