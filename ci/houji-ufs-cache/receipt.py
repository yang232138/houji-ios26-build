"""Bind the linked standalone kernel to the source-only CI inputs."""

import hashlib
import json
import os
import struct
import sys
from pathlib import Path

xnu, kernel, sources, evidence = map(Path, sys.argv[1:])
ufs = xnu / "iokit/Kernel/houji-ufs-root"
data = kernel.read_bytes()
magic, cpu, subtype, filetype = struct.unpack_from("<4I", data)
if (magic, cpu, subtype & 0xFFFFFF, filetype) != (0xFEEDFACF, 0x100000C, 2, 2):
    raise SystemExit("Expected a standalone arm64e Mach-O")
for marker in (
    b"Darwin Kernel Version 25.6.0:",
    b"read-only cache: translated UFS DMA active",
    b"md2 bound to independent read-only HFSX RAM carrier",
    b"native stock GPT verified 408fe905/545b95f2",
    b"HOUJI UFS CACHE: RAM root restricted to HFS",
    b"UEFI handoff matched SID",
    b"SMMU %s code=%u phase=%u fsr=%x slot=%u bank=%u",
):
    if marker not in data:
        raise SystemExit(f"Linked kernel missing marker {marker!r}")
files = [ufs / name for name in (
    "HoujiCacheReadPolicy.h", "HoujiCacheDmaMap.h", "HoujiCacheDmaLive.inc",
    "HoujiUfsRead.cpp", "RootCommands.h", "HoujiUfsHandoff.h", "ArmSmmu4KProgram.c",
)]
files += [sources / "kernel-source.patch", sources / "cache-vfs-policy.patch"]
files += [ufs / "HoujiStockGpt.h", ufs / "HoujiCacheRam.h"]
usb_preflight = (sources / "usb-preflight.patch").is_file()
if usb_preflight:
    if b"HOUJI USB PREFLIGHT: SID40" not in data or b"HOUJI USB PREFLIGHT: DWC3" not in data:
        raise SystemExit("Linked kernel missing the USB preflight")
    files += [sources / "usb-preflight.patch", ufs / "HoujiUsbPreflight.h"]
receipt = {
    "profile": "houji-23g90-ufs-cache-readonly",
    "uefi_handoff": True,
    "smmu_bounded_aperture": True,
    "independent_ram_cache": True,
    "usb_preflight": usb_preflight,
    "usb_preflight_replay": usb_preflight and b"HOUJI USB SNAPSHOT: saved at XNU bring-up" in data,
    "evidence_class": "host",
    "kernel_sha256": hashlib.sha256(data).hexdigest(),
    "source_sha256": {path.name: hashlib.sha256(path.read_text().encode()).hexdigest()
                      for path in files},
    "commit": os.environ["GITHUB_SHA"],
    "run_id": os.environ["GITHUB_RUN_ID"],
}
(evidence / "kernel-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
print("PASS: kernel contains the translated DMA, read-only md2 and RAM root policies")
