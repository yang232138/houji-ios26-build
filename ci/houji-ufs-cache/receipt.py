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
usb_cache = (sources / "usb-cache.patch").is_file()
usb_cache_files = (
    "HoujiUsbCache.h", "HoujiUsbCacheTransport.h", "HoujiUsbCacheManifest.h",
    "HoujiUsbLease.h", "HoujiUsbDmaLayout.h", "HoujiUsbDmaSession.h",
    "houji-cache-stream.h", "houji-cache-stream.c",
    "houji-cache-usb-wire.h", "houji-cache-usb-wire.c", "houji-cache-usb-witness.h",
    "houji_usb_debug.c", "houji_usb_protocol.h", "houji_usb_policy.h",
    "houji_ram_upload.h", "houji_ram_upload.c", "houji_debug.c",
    "houji_log_ring.h", "houji_upload_test_target.c",
)
if usb_cache:
    if not usb_preflight:
        raise SystemExit("USB cache integration requires the USB preflight baseline")
    for marker in (
        b"HOUJI USB CACHE: SID40 slot=%u bank=%u translated DMA active",
        b"HOUJI USB CACHE: witness offset=%llu bytes=%u SHA256 PASS",
        b"HOUJI USB CACHE: DWC3 running iova=%llx dma=%llx; CDC serial HOUJIDBG001",
        b"HOUJI USB: stopped: %s [first failure replay]",
        b"HOUJI USB EVENTS:",
        b"HOUJI USB FIRST READ:",
        b"HOUJI USB BULK OUT: requested=%u posted=%u MPS=%u",
        b"HOUJI PAC1 p=%d",
        b"HOUJI PAC2 p=%d",
        b"HOUJI USB CACHE: md2 bound to verified read-only HFSX USB volume bytes=%llu",
    ):
        if marker not in data:
            raise SystemExit(f"Linked kernel missing USB cache marker {marker!r}")
    files += [sources / "usb-cache.patch"]
    files += [sources / name for name in usb_cache_files]
    files += [sources / "pac-diagnostics.py"]
    if b"HOUJI XPC p=%d signal=5" not in data:
        raise SystemExit("Linked kernel missing xpcproxy SIGTRAP telemetry")
    files += [sources / "xpc-trap-overlay.py"]
    if b"IOSURFACE published=%u clients=%u attempts=%u creates=%u" not in data or b"Read-only houji display qualification counters" not in data:
        raise SystemExit("Linked kernel missing the read-only display stage telemetry")
    files += [sources / "display-stage-overlay.py"]
if b"A31 resource preparation errno=%d" not in data or b"houji.md" not in data:
    raise SystemExit("Missing A32 markers")
files += [xnu / "bsd/dev" / k for k in ("memdev.c","a31_gate.inc","a32_status.h","houji_a32_status.c")]
files += [ufs / k for k in ("a31_frames.inc","a31_io.inc","a31_pins.h")]
files += [sources / "a32_integrate.py"]
receipt = {
    "profile": "houji-23g90-ufs-cache-readonly",
    "uefi_handoff": True,
    "smmu_bounded_aperture": True,
    "independent_ram_cache": True,
    "usb_preflight": usb_preflight,
    "usb_preflight_replay": usb_preflight and b"HOUJI USB SNAPSHOT: saved at XNU bring-up" in data,
    "usb_cache": usb_cache,
    "evidence_class": "host",
    "kernel_sha256": hashlib.sha256(data).hexdigest(),
    "source_sha256": {path.name: hashlib.sha256(path.read_text().encode()).hexdigest()
                      for path in files},
    "commit": os.environ["GITHUB_SHA"],
    "run_id": os.environ["GITHUB_RUN_ID"],
}
(evidence / "kernel-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
print("PASS: kernel contains the translated DMA, read-only md2 and RAM root policies")
