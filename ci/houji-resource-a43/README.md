# A4.3 — lsd lifecycle recovered; all three exits are SIGABRT

This directory archives the A4.3 helper/source change and its compact
machine-readable evidence. The arm64e kernel is unchanged from A4.1/A4.2 and
its Actions receipt remains commit `2ac003ff624239acba2ac87f043e8c03d8c546b0`
(run 50982523335).

## What changed

- `houji-ram-data-init2.c` (final generated source) and the
  `final_generated/houji-userstate-observer.h` /
  `houji-latelife-observer.h` headers implement the minimal A4.3 observer:
  set up the kqueue service watches before a now-quiet md3 mount, fix the
  missing sixth service label, and actually report the previously recorded
  late-life events (`L1/L0/L2/L3/E1/C1/G0/G1`). The detailed report is
  `report.md`.
- `patch-a43.py` is the exact patch applied to the stage-lsd1 generated
  helper source. `install-hfs.py`, `build-root-lzma.py`, `pack_input.py`,
  `pack.sh`, `preflight.py`, `gate.py`, `audit_after.py`, `once.py` are the
  A4.3 packaging/identity chain. The kernel and lsd binary/plist are not
  changed.

## Result

- Image `resource-a43.img`: 52,760,576 B, SHA-256
  `88752d33db457eaa640a934b32874328c1b72199b16dddcfe10a29688480023f`.
- Helper: 104,672 B, SHA-256
  `213a7f0488bb9ba669f9867bbcd5294517a9243f8557da8aa8427df81bc28d03`,
  CDHash `9b2d24f75657dc5c02e4b71c46fcb6daae6e2d3e`.
- md3 still mounts read-only: `vfs=2`, `resource_read=11`, 44 grants,
  `md3_bytes` +34,816 B, waits=1, no failures/timeouts/rejections.
- lsd actually ran three times: PID 14, 21, 25. UID/GID 501/501; PID14
  ppid=1. All three ended with kqueue NOTE_EXIT
  `flags=0x86000000, data=0x00000006` → **SIGABRT** (not a normal exit code).
  Two new instances appeared after the first two exits.
- The deeper abort trigger (assertion/stack/returned error), the client that
  triggered lsd, spawn errno and MachServices registration are still not
  captured. The partial G1 line is a kernel dyld-shared-region message, not
  a crash stack. No visible SpringBoard UI; D1/D2 client/add/swap counts
  remain zero.

## Evidence

`evidence/` holds the full structured analysis, all complete diagnostic
frames plus the known partial G1 frame, the compact lsd lifecycle, events,
timeline and hashes. Raw `io.jsonl`/`status.jsonl` and the image remain in
the local run outputs (`outputs/resource-a43/`). No vendor binary or
non-public OEM file is uploaded. Scripts retain original absolute paths for
auditability.
