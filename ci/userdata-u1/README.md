# houji U1 — offline native storage

This directory stages a read-only UFS overlay against the frozen houji kernel inputs.
The default policy has no device fingerprints. It returns before controller takeover.
The branch has no boot or install job. The overlay is isolated from the A4 build.

## Reproduce the host check

Use a little-endian Linux host with Python 3.10+, GCC with C++17 and UBSan, and
OpenSSL development headers. Extract the local A4.9 source archive in a private
directory. Use the pinned houji overlay from the source lock. The first argument
is the directory containing the qualified A4.9 transport sources and memdev_ops.h.
The second contains HoujiReadPolicy.h and HoujiGptCheck.h.

```sh
python3 -B test.py "$qualified" "$upstream"
```

An optional `--sample /local/path/volume.hfsx` reads just the first and final
4096-byte pages of a regular file. The harness supplies synthetic GPTs and a
synthetic partition location. Test pins live only in the test process.

`stage.py` requires exact source digests after newline normalization and a new
destination. It emits source replacements for the UFS directory plus memdev.c
for the corresponding BSD source location. It is an overlay generator, not a
full kernel build. The test compiles the reader, the real command allowlist,
GPT primitives and U1Bind.inc against mock transport, lock and mdev functions.
XNU headers, the full patched translation units, firmware and hardware are
outside this host test.

## Read path

- Reuse the board's UFS and translated DMA handoff. Only allow bounded READ(10)
  on LUN 0 in addition to the previous no-data bring-up commands. Serialize
  discovery before exposing any storage. Check both GPTs and both entry tables.
- Require a dedicated Unix partition and a separate Android userdata entry.
  A missing or ambiguous target fails discovery. Grant a single bounded read
  for each metadata step. After publication, limit requests to the selected
  immutable ranges. No Data overlay, partition writer or USB storage fallback.
- HFSX mode consumes an explicitly pinned relative window, primary and alternate
  headers and 4096-byte allocation geometry. The separate APFS reference mode
  checks two image windows, nested GPT, container size and NX checksums.
  Metadata fingerprints do not provide full payload integrity.
- Slot 4 is the read-only candidate. The two-window profile also uses slot 5.
  Neither slot is selected as the boot root. The legacy command path remains
  available only through its original boot profile.
- Device-specific policy, full payload validation, native root selection, cache
  coverage and persistent Data admission require a separate integration step.
  An HFSX cache sample by itself cannot establish that a volume is bootable.
