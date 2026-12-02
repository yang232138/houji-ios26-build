#!/usr/bin/env python3
"""Mount Apple's RestoreRamDisk on a macOS runner and report its composition.

Purpose: decide whether a trimmed recovery volume can fit the 90 MiB budget
that the 256 MiB Kernel window leaves for a kernel-field payload. No device,
no writes outside the runner. If the volume is encrypted or unreadable, the
report says so and the trimming plan is abandoned.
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


class HttpRangeFile(io.RawIOBase):
    def __init__(self, url, size, block=16 << 20):
        self.url, self.size, self.block = url, size, block
        self.position = 0
        self._start = -1
        self._data = b""

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=io.SEEK_SET):
        self.position = offset if whence == io.SEEK_SET else (
            self.position + offset if whence == io.SEEK_CUR else self.size + offset)
        return self.position

    def read(self, count=-1):
        if count is None or count < 0:
            count = self.size - self.position
        count = min(count, self.size - self.position)
        if count <= 0:
            return b""
        start = self.position // self.block
        if self._start != start:
            begin = start * self.block
            end = min(self.size, begin + self.block) - 1
            req = urllib.request.Request(self.url, headers={
                "Range": f"bytes={begin}-{end}", "User-Agent": "houji-ci"})
            with urllib.request.urlopen(req, timeout=180) as res:
                self._data = res.read()
            self._start = start
        data = self._data[self.position - self._start * self.block:][:count]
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


def fetch_member(work: Path):
    target = work / "restore.img"
    if target.exists():
        return target
    req = urllib.request.Request(IPSW, method="HEAD", headers={"User-Agent": "houji-ci"})
    with urllib.request.urlopen(req, timeout=90) as res:
        size = int(res.headers["Content-Length"])
    archive = HttpRangeFile(IPSW, size)
    with zipfile.ZipFile(archive) as z:
        manifest = z.read("BuildManifest.plist")
        if hashlib.sha256(manifest).hexdigest() != BUILD_MANIFEST_SHA256:
            raise SystemExit("BuildManifest differs")
        info = z.getinfo(MEMBER)
        if info.file_size != MEMBER_BYTES:
            raise SystemExit("member size differs")
        digest = None
        for identity in plistlib.loads(manifest)["BuildIdentities"]:
            rr = identity.get("Manifest", {}).get("RestoreRamDisk")
            if rr and rr.get("Info", {}).get("Path") == MEMBER:
                digest = rr.get("Digest")
                break
        if not digest:
            raise SystemExit("digest missing")
        data = z.read(MEMBER)
    if zlib.crc32(data) & 0xFFFFFFFF != info.CRC or hashlib.sha384(data).digest() != digest:
        raise SystemExit("member identity mismatch")
    _, _, pos = read_tlv(data, 0)
    for _ in range(3):
        _, n, offset = read_tlv(data, pos)
        pos = offset + n
    kind, payload_size, payload_offset = read_tlv(data, pos)
    if kind != 0x04 or payload_size != PAYLOAD_BYTES:
        raise SystemExit("IM4P payload shape differs")
    payload = data[payload_offset:payload_offset + payload_size]
    if zlib.crc32(payload) & 0xFFFFFFFF != PAYLOAD_CRC32 or payload[32:36] != b"NXSB":
        raise SystemExit("APFS container differs")
    target.write_bytes(payload)
    return target


def mount(image: Path):
    # hdiutil -nomount yields the APFS physical store; let attach mount the
    # volume itself, then read the /Volumes path from its table.
    proc = subprocess.run(["hdiutil", "attach", "-readonly", "-nobrowse", "-noverify",
                           "-noautoopen", str(image)],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        return None, proc
    for line in proc.stdout.splitlines():
        for part in reversed([p.strip() for p in line.split("\t") if p.strip()]):
            if part.startswith("/Volumes/"):
                return part, proc
    return None, proc


def main():
    work = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "restore-eval"
    work.mkdir(parents=True, exist_ok=True)
    image = fetch_member(work)
    mountpoint, proc = mount(image)
    attach = {"rc": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
    if not mountpoint:
        report = {"status": "mount-failed", "attach_log": attach}
        (work / "composition.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))
        return 0
    files = []
    total = 0
    for root, _dirs, names in os.walk(mountpoint):
        for name in names:
            path = Path(root) / name
            try:
                size = path.stat().st_size
            except OSError:
                continue
            total += size
            files.append((str(path.relative_to(mountpoint)), size, path.stat().st_blocks * 512))
    files.sort(key=lambda item: item[2], reverse=True)
    core_names = ("/sbin/launchd", "/usr/lib/dyld", "/usr/lib/libSystem", "libdispatch",
                  "/System/Library/CoreServices", "libxpc", "libobjc", "libc++")
    core = [item for item in files if any(key in item[0] for key in core_names)]
    report = {"status": "mounted", "mountpoint": mountpoint, "files": len(files),
              "total_bytes": total, "total_actual": sum(a for _,_,a in files), "top": files[:120],
              "core_bytes": sum(size for _, size, _ in core), "core_actual": sum(a for _, _, a in core),
              "core_files": core[:80],
              "trim_estimate_bytes": sum(item[1] for item in files[: int(len(files) * 0.6)]),
              "attach_log": attach}
    (work / "composition.json").write_text(json.dumps(report, indent=2) + "\n")
    subprocess.run(["hdiutil", "detach", mountpoint], capture_output=True, text=True)
    print(json.dumps({k: report[k] for k in ("status", "files", "total_bytes", "core_bytes")}, indent=2))


if __name__ == "__main__":
    sys.exit(main())


