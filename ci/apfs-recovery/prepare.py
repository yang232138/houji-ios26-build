#!/usr/bin/env python3
"""Prepare the independent APFS recovery boot inputs on the CI runner.

DarwinBoot natively reads the DBRDISK1 sparse ramdisk format: it keeps only
nonzero 4 KiB pages and expands them into real zeroed RAM, so the restore
container travels inside the FAT payload without a decompressor in UEFI.

Steps:
  * fetch Apple's RestoreRamDisk over HTTP range, verify ZIP CRC / manifest
    SHA-384 / IM4P shape / APFS NXSB header
  * convert the 232,783,872-byte APFS container to DBRDISK1 (~191 MiB)
  * grow the FAT payload to 224 MiB, add Payloads/restore.packed, and select a
    `type = "xnu"` entry that passes it to DarwinBoot as the initrd
  * raise HoujiRamDiskDxe's payload bound to 224 MiB

No device access and no writes outside the runner workspace.
"""
import hashlib
import io
import json
import os
import plistlib
import struct
import subprocess
import sys
import urllib.request
import zipfile
import zlib
from pathlib import Path

IPSW = "https://updates.cdn-apple.com/2026SummerFCS/f768ecdf-e037-44e6-bfa6-949b6d127c4f/iPhone18,1_26.6.2_23G90_Restore.ipsw"
MEMBER = "094-95379-094.dmg"
MEMBER_BYTES = 232783899
PAYLOAD_BYTES = 232783872
PAYLOAD_CRC32 = 0x04A656AE
BUILD_MANIFEST_SHA256 = "0764b189502cfa2f3e2cc0350d1d8ab132d36916cbf25884ae76f7cb0a6d8973"
PAGE = 4096
FAT_IMAGE_BYTES = 0xE000000  # 224 MiB, fits the 256 MiB reserved Kernel window.


class HttpRangeFile(io.RawIOBase):
    def __init__(self, url, size, block=8 << 20):
        self.url = url
        self.size = size
        self.block = block
        self.position = 0
        self._block_start = -1
        self._block = b""

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=io.SEEK_SET):
        if whence == io.SEEK_SET:
            self.position = offset
        elif whence == io.SEEK_CUR:
            self.position += offset
        else:
            self.position = self.size + offset
        if self.position < 0:
            raise ValueError("negative seek")
        return self.position

    def read(self, count=-1):
        if count is None or count < 0:
            count = self.size - self.position
        count = min(count, self.size - self.position)
        if count <= 0:
            return b""
        start = self.position // self.block
        if self._block_start != start:
            begin = start * self.block
            end = min(self.size, begin + self.block) - 1
            req = urllib.request.Request(self.url, headers={
                "Range": f"bytes={begin}-{end}", "User-Agent": "houji-ci"})
            with urllib.request.urlopen(req, timeout=180) as res:
                self._block = res.read()
            if len(self._block) != end - begin + 1:
                raise IOError("short range read")
            self._block_start = start
        offset = self.position - self._block_start * self.block
        data = self._block[offset:offset + count]
        self.position += len(data)
        return data


def read_tlv(data, pos):
    tag, n = data[pos:pos + 2]
    pos += 2
    if n & 0x80:
        width = n & 0x7F
        n = int.from_bytes(data[pos:pos + width], "big")
        pos += width
    return tag, n, pos


def fetch_restore(work: Path):
    target = work / "restore.packed"
    if target.exists():
        print("restore ramdisk already staged")
        return
    request = urllib.request.Request(IPSW, method="HEAD", headers={"User-Agent": "houji-ci"})
    with urllib.request.urlopen(request, timeout=90) as res:
        size = int(res.headers["Content-Length"])
    print(f"IPSW {size} bytes")
    archive = HttpRangeFile(IPSW, size)
    with zipfile.ZipFile(archive) as z:
        manifest = z.read("BuildManifest.plist")
        if hashlib.sha256(manifest).hexdigest() != BUILD_MANIFEST_SHA256:
            raise SystemExit("BuildManifest differs from the verified build")
        info = z.getinfo(MEMBER)
        if info.file_size != MEMBER_BYTES:
            raise SystemExit(f"RestoreRamDisk size {info.file_size} != {MEMBER_BYTES}")
        digest = None
        m = plistlib.loads(manifest)
        for identity in m["BuildIdentities"]:
            rr = identity.get("Manifest", {}).get("RestoreRamDisk")
            if rr and rr.get("Info", {}).get("Path") == MEMBER:
                digest = rr.get("Digest")
                break
        if not digest:
            raise SystemExit("RestoreRamDisk digest missing from BuildManifest")
        data = z.read(MEMBER)
    if zlib.crc32(data) & 0xFFFFFFFF != info.CRC:
        raise SystemExit("RestoreRamDisk ZIP CRC mismatch")
    if hashlib.sha384(data).digest() != digest:
        raise SystemExit("RestoreRamDisk manifest SHA-384 mismatch")
    _, _, pos = read_tlv(data, 0)
    for _ in range(3):
        _, n, offset = read_tlv(data, pos)
        pos = offset + n
    kind, payload_size, payload_offset = read_tlv(data, pos)
    if kind != 0x04 or payload_size != PAYLOAD_BYTES:
        raise SystemExit("RestoreRamDisk IM4P payload shape differs")
    payload = data[payload_offset:payload_offset + payload_size]
    if zlib.crc32(payload) & 0xFFFFFFFF != PAYLOAD_CRC32:
        raise SystemExit("APFS container CRC differs from the verified member")
    if payload[32:36] != b"NXSB" or struct.unpack_from("<I", payload, 36)[0] != PAGE:
        raise SystemExit("APFS container header differs")

    # DBRDISK1: header, page-aligned extents, concatenated nonzero pages.
    extents = []
    chunks = []
    run_start = None
    for offset in range(0, len(payload), PAGE):
        block = payload[offset:offset + PAGE]
        if any(block):
            if run_start is None:
                run_start = offset
            chunks.append(block)
        elif run_start is not None:
            extents.append((run_start, offset - run_start))
            run_start = None
    if run_start is not None:
        extents.append((run_start, len(payload) - run_start))
    if not extents or len(extents) > 65536:
        raise SystemExit("DBRDISK1 extent table out of range")
    body = b"".join(chunks)
    header = struct.pack("<8sIIQQ", b"DBRDISK1", 1, PAGE, PAYLOAD_BYTES, len(extents))
    table = b"".join(struct.pack("<QQ", offset, length) for offset, length in extents)
    packed = header + table + body
    if len(packed) > 0x10000000:
        raise SystemExit("packed ramdisk exceeds the loader input bound")
    target.write_bytes(packed)
    record = {"member": MEMBER, "member_bytes": len(data), "payload_bytes": PAYLOAD_BYTES,
              "payload_crc32": f"{PAYLOAD_CRC32:08x}",
              "payload_sha256": hashlib.sha256(payload).hexdigest(),
              "packed_bytes": len(packed), "extents": len(extents),
              "packed_sha256": hashlib.sha256(packed).hexdigest(),
              "logical_bytes": PAYLOAD_BYTES}
    (work / "restore.json").write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps(record, indent=2))


def grow_payload(base: Path, work: Path):
    import shutil
    old = base / "payload.img"
    new = work / "payload-recovery.img"
    if new.exists():
        new.unlink()
    with new.open("wb") as handle:
        handle.truncate(FAT_IMAGE_BYTES)
    subprocess.run(["mformat", "-i", str(new), "-v", "HOUJIESP", "-F", "::"], check=True)
    staged = work / "old-payload"
    if staged.exists():
        shutil.rmtree(staged)
    staged.mkdir()
    subprocess.run(["mcopy", "-s", "-i", str(old), "::/", str(staged) + "/"], check=True)
    for top in sorted(staged.iterdir()):
        subprocess.run(["mcopy", "-s", "-i", str(new), str(top), "::/"], check=True)
    subprocess.run(["mcopy", "-o", "-i", str(new), str(work / "restore.packed"),
                    "::/Payloads/restore.packed"], check=True)
    toml = Path(os.environ["GITHUB_WORKSPACE"]) / "ci/apfs-recovery/unixnu.toml"
    subprocess.run(["mcopy", "-o", "-i", str(new), str(toml), "::/EFI/UniXNU/unixnu.toml"], check=True)
    data = new.read_bytes()
    if data[71:90] != b"HOUJIESP   FAT32   ":
        raise SystemExit("FAT payload identity differs")
    if len(data) != FAT_IMAGE_BYTES:
        raise SystemExit("FAT payload size differs")
    listing = subprocess.run(["mdir", "-i", str(new), "::/", "-/", "-b"], check=True,
                             capture_output=True, text=True).stdout.replace("\\", "/")
    for required in ("Payloads/restore.packed", "Payloads/kernel.macho",
                     "Drivers/DarwinBoot.efi", "EFI/UniXNU/unixnu.toml"):
        if required not in listing:
            raise SystemExit("payload member missing: " + required)
    selected = subprocess.run(["mtype", "-i", str(new), "::/EFI/UniXNU/unixnu.toml"],
                              check=True, capture_output=True, text=True).stdout
    if "restore.packed" not in selected or "type = \"xnu\"" not in selected:
        raise SystemExit("unixnu.toml did not select the recovery ramdisk")
    crc = zlib.crc32(data) & 0xFFFFFFFF
    record = {"bytes": len(data), "crc32": f"{crc:08x}", "contains_xnu": True,
              "physical_storage_drivers": False, "contains_oem_diagnostic_patches": False,
              "test_scope": "Independent APFS recovery boot: verified RestoreRamDisk, DarwinBoot, XNU",
              "storage_write_policy": "No UFS access; RAM-only recovery ramdisk.",
              "native_storage_policy": "No native root publication",
              "sha256": hashlib.sha256(data).hexdigest()}
    (work / "payload-recovery.json").write_text(json.dumps(record, indent=2) + "\n")
    print("payload grown", json.dumps(record))


def raise_ramdisk_bound(uefi: Path):
    """Replace the fixed-window RAM disk with a RAM-wide scanner: the restore
    payload now travels in the Android ramdisk field, outside the EFI Image's
    reserved 256 MiB window."""
    source = Path(os.environ["GITHUB_WORKSPACE"]) / "ci/apfs-recovery/RamDiskDxe.c"
    target = uefi / "Platforms/Xiaomi/houjiPkg/Drivers/HoujiRamDiskDxe/HoujiRamDiskDxe.c"
    target.write_bytes(source.read_bytes())
    stage = Path(os.environ["GITHUB_WORKSPACE"]) / "ci/houji-public-ram/stage-ram-payload.py"
    st = stage.read_text(encoding="utf-8")
    if "0xE000000" not in st:
        st = st.replace("(0x4000000, 0xC000000)", "(0x4000000, 0xC000000, 0xE000000)")
        stage.write_text(st, encoding="utf-8", newline="\n")
    print("RAM disk scanner installed")


def install_bootshim(uefi: Path):
    """The pin does not ship the prebuilt 112-byte BootShim; restore the one
    built for FD_BASE=0xA7100000 / FD_SIZE=0x300000 that pack-uefi validates."""
    import base64
    target = uefi / "BootShim/BootShim.bin"
    if target.exists():
        return
    packed = (Path(os.environ["GITHUB_WORKSPACE"]) / "ci/apfs-recovery/bootshim.b64").read_text()
    data = base64.b64decode(packed)
    if len(data) != 112 or data[56:60] != b"ARM\x64":
        raise SystemExit("BootShim identity differs")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def decode_dtb():
    import base64
    target = Path(os.environ["GITHUB_WORKSPACE"]) / "ci/apfs-recovery/boot-compatible.dtb"
    if target.exists():
        return
    data = base64.b64decode((target.parent / "boot-compatible.dtb.b64").read_text())
    if data[:4] != b"\xd0\x0d\xfe\xed" or struct.unpack_from(">I", data, 4)[0] != len(data):
        raise SystemExit("compatible DTB identity differs")
    target.write_bytes(data)


def make_probe_payload(base: Path, work: Path, mib: int):
    """Size-control experiment: same ramdisk-field transport, no restore image."""
    import shutil
    old = base / "payload.img"
    new = work / f"probe-{mib}.img"
    with new.open("wb") as handle:
        handle.truncate(mib << 20)
    subprocess.run(["mformat", "-i", str(new), "-v", "HOUJIESP", "-F", "::"], check=True)
    staged = work / "probe-stage"
    if staged.exists():
        shutil.rmtree(staged)
    staged.mkdir()
    subprocess.run(["mcopy", "-s", "-i", str(old), "::/", str(staged) + "/"], check=True)
    for top in sorted(staged.iterdir()):
        subprocess.run(["mcopy", "-s", "-i", str(new), str(top), "::/"], check=True)
    data = new.read_bytes()
    record = {"bytes": len(data), "crc32": f"{zlib.crc32(data) & 0xFFFFFFFF:08x}",
              "contains_xnu": True, "physical_storage_drivers": False,
              "contains_oem_diagnostic_patches": False,
              "test_scope": f"ABL boot-size probe: {mib} MiB ramdisk field, no restore image",
              "storage_write_policy": "No UFS access.", "native_storage_policy": None,
              "sha256": hashlib.sha256(data).hexdigest()}
    (work / f"probe-{mib}.json").write_text(json.dumps(record, indent=2) + "\n")
    (base / "payload-select").write_text(str(new) + "\n")
    print("probe payload", mib, json.dumps(record))


def main():
    base = Path(os.environ["RUNNER_TEMP"]) / "houji-firmware"
    work = base / "apfs-recovery"
    work.mkdir(exist_ok=True)
    probe = os.environ.get("HOUJI_APFS_PROBE_MIB", "").strip()
    if probe:
        decode_dtb()
        install_bootshim(base / "uefi")
        make_probe_payload(base, work, int(probe))
        return
    decode_dtb()
    fetch_restore(work)
    install_bootshim(base / "uefi")
    raise_ramdisk_bound(base / "uefi")
    grow_payload(base, work)
    (base / "payload-select").write_text(str(work / "payload-recovery.img") + "\n")


if __name__ == "__main__":
    sys.exit(main())
