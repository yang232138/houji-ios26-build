"""Build the exact U1 reader on Linux. All disk structures exist only in memory."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile
import uuid
import zlib

from stage import stage, HERE

BLOCK = 4096
LAST = 61951999
BASE = 8000000
TYPE = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le


def sha(data):
    return hashlib.sha256(data).digest()


def gpt(entries, backup=False):
    header = bytearray(BLOCK)
    own, peer, table = (LAST, 1, LAST - 4) if backup else (1, LAST, 2)
    struct.pack_into("<8sIIII4Q16sQIII", header, 0, b"EFI PART", 0x10000, 92, 0, 0,
                     own, peer, 6, LAST - 5, bytes([7]) * 16, table, 64, 128,
                     zlib.crc32(entries))
    struct.pack_into("<I", header, 16, zlib.crc32(header[:92]))
    return header + entries


def entry(name, slot, start, end):
    return struct.pack("<16s16sQQQ72s", TYPE, bytes([slot]) * 16, start, end, 0,
                       name.encode("utf-16-le"))


def manifest():
    page = bytearray(BLOCK)
    struct.pack_into("<8sIIQ", page, 0, b"SHNGROOT", 1, 2, 9382658048)
    for i, (name, base, size) in enumerate([(b"OS", 1048576, 6077580800),
                                         (b"SystemOS", 6079643648, 3303014400)]):
        struct.pack_into("<32sQQII32s", page, 24 + i * 128, name, base, size, 512, 1, sha(name))
    page[4064:] = sha(page[:4064])
    return page


def nested(first=2048, count=5368709120 // 512):
    image = bytearray(BLOCK)
    struct.pack_into("<8sIIII4Q16sQIII", image, 512, b"EFI PART", 0x10000, 92, 0, 0,
                     1, 6077580800 // 512 - 1, 34, 6077580800 // 512 - 34,
                     bytes([9]) * 16, 2, 128, 128, 0)
    struct.pack_into("<I", image, 528, zlib.crc32(image[512:604]))
    image[1024:1152] = entry("APFS", 4, first, first + count - 1)
    return image


def nx(size):
    data = bytearray(BLOCK)
    struct.pack_into("<4sIQ", data, 32, b"NXSB", BLOCK, size // BLOCK)
    a = b = 0
    mod = 0xffffffff
    for (word,) in struct.iter_unpack("<I", data[8:]):
        a = (a + word) % mod
        b = (b + a) % mod
    low = mod - (a + b) % mod
    struct.pack_into("<II", data, 0, low, mod - (a + low) % mod)
    return data


def exercise(exe, sample):
    def run(expected, entries, *, mirror=None, page=None, corrupt=None, table=None, hfs=None):
        primary = gpt(entries)
        backup = gpt(entries if mirror is None else mirror, True)
        root = manifest() if page is None else page
        table = nested() if table is None else table
        os_nx = nx(5368709120)
        system_nx = nx(3303014400)
        if corrupt == "os":
            os_nx[0] ^= 1
        if corrupt == "size":
            system_nx = nx(4096)
        if hfs:
            os_nx, system_nx = bytearray(BLOCK), bytearray(BLOCK)
            for buf, offset in ((os_nx, 1024), (system_nx, BLOCK - 1024)):
                struct.pack_into(">2sH", buf, offset, b"HX", 5)
                struct.pack_into(">III", buf, offset + 40, BLOCK, 8388608, 117)
            if corrupt == "alternate":
                system_nx[-1024] = 0
            if corrupt == "geometry":
                os_nx[1024 + 40] = 1
        if corrupt == "local":
            os_nx, system_nx = pages
        pins = sha(primary) + sha(backup) + sha(table) + sha(os_nx) + sha(system_nx) + sha(root)
        if corrupt == "pin":
            pins = bytes(192)
        if corrupt == "crc":
            primary[16] ^= 1
            pins = sha(primary) + pins[32:]
        if corrupt == "backup":
            backup[16] ^= 1
            pins = pins[:32] + sha(backup) + pins[64:]
        subprocess.run([exe], input=primary + backup + root + table + os_nx + system_nx + struct.pack("<QQ", *(hfs or (0, 0))) + pins + bytes([expected]), check=True)

    android = entry("userdata", 1, 1024, BASE - 1)
    target = entry("unixnu", 2, BASE, BASE + 16777215)
    layout = (android + target).ljust(8192, b"\0")
    profile = (6291712, 8388608)
    run(9, layout, hfs=profile)
    if sample:
        if not sample.is_file() or sample.suffix != ".hfsx":
            raise ValueError("expected a local HFSX file")
        size = sample.stat().st_size
        if size < 2 * BLOCK or size % BLOCK:
            raise ValueError("invalid file alignment")
        with sample.open("rb") as image:
            primary_page = image.read(BLOCK)
            image.seek(-BLOCK, 2)
            pages = primary_page, image.read(BLOCK)
        run(9, layout, hfs=(profile[0], size // BLOCK), corrupt="local")
        print("PASS: supplied HFSX file header and alternate, geometry only")
    run(4, layout, hfs=(0, profile[1]))
    run(4, layout, hfs=(profile[0], 2**64 - 1))
    run(4, layout, hfs=(2**64 - 1, profile[1]))
    run(5, layout, hfs=profile, corrupt="geometry")
    run(6, layout, hfs=profile, corrupt="alternate")
    run(9, layout)  # eight discovery requests followed by the transfer suite
    run(6, layout, table=nested(first=33))
    run(6, layout, table=nested(first=2049))
    run(6, layout, table=nested(count=1 << 54))
    run(6, layout, table=nested(count=7))
    run(7, layout, corrupt="os")
    run(8, layout, corrupt="size")
    run(2, layout, corrupt="pin")
    run(2, layout, corrupt="crc")
    run(4, layout, corrupt="backup")
    run(4, layout, mirror=android.ljust(8192, b"\0"))
    run(4, android.ljust(8192, b"\0"))
    run(4, target.ljust(8192, b"\0"))
    for extra in (entry("unixnu", 3, 16, 200), entry("userdata", 3, 16, 200),
                  entry("other", 2, 16, 200), entry("other", 3, BASE, BASE),
                  entry("other", 3, 15, 14), entry("other", 3, 25000000, LAST)):
        run(4, android + target + extra + layout[384:])
    for start, end in ((BASE - 1, BASE + 16777215), (BASE, BASE + 9382658048 // BLOCK - 2)):
        run(4, android + entry("unixnu", 2, start, end) + layout[256:])
    run(4, android + bytes([1]) + target[1:] + layout[256:])
    bad = manifest()
    bad[-1] ^= 1
    run(5, layout, page=bad)
    for pos in (0, 8, 12, 16, 24, 56, 64, 72, 76, 152, 184, 192, 200, 204, 280):
        bad = manifest()
        bad[pos] ^= 1
        bad[4064:] = sha(bad[:4064])
        run(5, layout, page=bad)
    print("PASS: GPT redundancy, dedicated partition, no Android fallback, manifest rejection")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--sample", type=Path)
    parser.add_argument("qualified", type=Path)
    parser.add_argument("upstream", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        dst = Path(tmp) / "overlay"
        stage(args.qualified, args.upstream, dst)
        exe = Path(tmp) / "check"
        subprocess.run(["g++", "-std=c++17", "-O1", "-Wall", "-Wextra", "-Werror",
                        "-Wno-unused-function", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                        "-I", dst, "-I", args.qualified, HERE / "check.cpp", "-lcrypto", "-o", exe], check=True)
        exercise(exe, args.sample)
