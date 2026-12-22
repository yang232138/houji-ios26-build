# A4.2 — md3 resource volume mounted read-only

This directory archives the A4.2 source change and the evidence needed to
reproduce/read its result. It is an experiment branch artifact, not a new
kernel source tree: the arm64e kernel and its Actions receipt are unchanged
from A4.1 (commit `2ac003ff624239acba2ac87f043e8c03d8c546b0`, Actions run
`50982523335`).

## Change

- `houji-ram-data-init2.c` is the final generated source
  (`stage-lsd1.py` derivation + A4.2 `patch-helper.py`). It adds
  `observe_resource_mount()` after the verified md2 mount: wait for md3's
  `DKIOCGETBLOCKCOUNT == 16384`, verify `/Applications` is the empty
  root-filesystem directory 0:80:0775, issue one read-only hfs mount, verify
  `statfs`, then read and SHA-256-check
  `/Applications/Preferences.app/Info.plist`.
- `install-hfs.py` adds that empty directory to the A4.1 system HFS and
  replaces only the helper. `build-root-lzma.py` recompresses the combined
  root (the original root compression is reproduced exactly first).
- `pack_input.py`, `pack.sh`, `decoder.py`, `preflight.py`, `gate.py` and
  `audit_after.py` are the A4.2 packaging/identity-check scripts.
- `once.py` is the one-shot 300 s RAM boot harness copied from A4.1 (the
  gate prefix is resolved relative to this directory on the runner).

## Result

- Image: 52,744,192 B, SHA-256
  `b0962b75732a49dff2370514cefeb4cea8524940c56317675f4b3c067269ecca`.
- Root HFS: 226,492,416 B, CRC32 `c4653075`, SHA-256
  `132ed4e64779d0942004d823651ad4d5352b1a34859346139f245c4c2b58c8e5`.
- New helper: 104,480 B, SHA-256
  `2dcbd9f6500368a43cc1290eb9ac484bdcb46ca99d098eaeb9ea2cd5039ee94a`,
  CDHash `862e0dbc311fcec42aba86ece94e47933d50b47f`.
- One real boot: phase5/device3/errno0, md3 grants 44, resource reads 11,
  `vfs=2`, `first_md3_ro_ms=78900`; RM2 reported `mount-ret=0 errno=0`;
  RM4 reported 2,988 B Info.plist SHA-256 match.
- Android automatically recovered after the 300 s window.
- **Not achieved:** lsd's real PID/exit reason (not seen in this run's S0
  window), strict per-grant 3:1 device trace, IOSurface/FB client creation,
  or visible SpringBoard desktop.

## Evidence

`evidence/` contains the compact machine summaries and the frame/old-observer
decode, plus the per-file hashes. Raw `io.jsonl`/`status.jsonl` and the image
itself remain in the local run outputs (`outputs/resource-a42/`); no vendor
binary is uploaded here. The report is `report.md`.

Scripts retain their original absolute paths for auditability; rerunning them
requires recreating the documented `work/a42` scratch and the two pinned WSL
recovery trees. They are not claimed to be portable without that environment.
