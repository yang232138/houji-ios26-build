#!/usr/bin/env python3
"""Read the 23G90 IPSW central directory over HTTP range and report the
members needed to assemble the stock system volume, without downloading the
full 11.5 GiB archive. Read-only; no device access."""
import io
import json
import struct
import sys
import urllib.request
import zipfile

IPSW = "https://updates.cdn-apple.com/2026SummerFCS/f768ecdf-e037-44e6-bfa6-949b6d127c4f/iPhone18,1_26.6.2_23G90_Restore.ipsw"


class RangeFile(io.RawIOBase):
    def __init__(self, url, size, block=8 << 20):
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
            with urllib.request.urlopen(req, timeout=120) as res:
                self._data = res.read()
            self._start = start
        data = self._data[self.position - self._start * self.block:][:count]
        self.position += len(data)
        return data


def main():
    req = urllib.request.Request(IPSW, method="HEAD", headers={"User-Agent": "houji-ci"})
    with urllib.request.urlopen(req, timeout=60) as res:
        size = int(res.headers["Content-Length"])
    print("ipsw bytes", size)
    members = []
    with zipfile.ZipFile(RangeFile(IPSW, size)) as z:
        for info in z.infolist():
            lowered = info.filename.lower()
            if any(key in lowered for key in ("system", "cryptex", "data", "os.dmg", "app.dmg",
                                              "094-", "buildmanifest", "kernelcache")):
                members.append({"name": info.filename, "bytes": info.file_size,
                                "compressed": info.compress_size})
        manifest = z.read("BuildManifest.plist")
    members.sort(key=lambda item: item["bytes"], reverse=True)
    report = {"ipsw_bytes": size, "manifest_bytes": len(manifest),
              "members": members[:80],
              "largest_bytes": sum(m["bytes"] for m in members[:12])}
    print(json.dumps(report, indent=2))
    open("out/members.json", "w").write(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    sys.exit(main())
