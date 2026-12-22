# A4.4 — lsd SIGABRT path resolved to a CoreServices container-query failure

This directory archives the A4.4 diagnostic helper/source and its
machine-readable evidence. The arm64e kernel is unchanged from A4.1/A4.2/A4.3
and its Actions receipt remains commit
`2ac003ff624239acba2ac87f043e8c03d8c546b0` (run 50982523335). No new Actions
run was started. No original `lsd`, `usermanagerd`, `SpringBoard`, plist,
dyld, GPU/SMMU, or storage setting was changed.

## What changed

- `houji-ram-data-init2.c` and the two `final_generated/` headers start from
  the A4.3 source. A4.4 keeps the early kqueue watches, quiet md3 mount and
  labels fix. `patch-a44.py` replaces only the late-life event-detail
  reporting with bounded `userabort:` stack capture from `proc_kmsgbuf`.
- New wire records: `U0` counts, `U1 <service>,pid,slide,nframes`,
  `U2` addresses (first 12 of up to 24, split safely over 180-byte frames),
  and `U4` for an optional `usertrap:` line. Reports are emitted after
  `fd_report` and `HoujiCacheThawAll`; no old W/S0/D diagnostics were
  displaced.
- `symbolize_abort.py` and `tests/a44_parser_test.c` are the reproducible
  address symbolizer and the gcc parser/chunking tests. `abort-caller.disasm.txt`,
  `abort-symbols.json` and `abort-path.json` record the actual crash path.

## Result

- Image `resource-a44.img`: 52,764,672 B, SHA-256
  `54e99d281d03670c04b929d09785e794db746ee8bd8b7facd37c3779dc7192bd`.
- Helper: 104,896 B, SHA-256
  `da2d6af7071184b72f1055b4d4fe00d33b87c55ef8f5072fed2fd39a4d296352`,
  CDHash `3e8e539f957bdc02b23fac7bf755326efd3e8d11`.
- 5,300 contiguous ACK pairs (3,562 io + 1,738 status), 18 stats snapshots,
  19 complete diagnostic frames, no pending/unpaired requests. Final snapshot
  sample_ms=278275: vfs=2, md3 44 grants / 11 resource reads / 8,423,424 B /
  1 wait (31,275 µs), md2 4,997 grants / 4,996 completed / peak 5 /
  no failures or timeouts. Android recovered automatically.
- The new `U` records were received at 270.31–287.03 s without truncation.
  `U0 103958,16,0,16,0` and `U1 l,14,15c28000,11` followed by two `U2` lines.
  **`U1 u,0,0,0`**: no usermanagerd `userabort` line was present in the late
  kmsgbuf snapshot (its stack/Pc/LR/persona error therefore remain unknown).
- Low-36-bit canonicalization of the 11 raw return addresses gives 10
  executable locations in the verified 23G90 shared cache (the last token
  becomes zero, the end of the frame-pointer walk). The chain is
  `_abort+0x94` → CoreServices `0x18178b07c..0x18178b390` → a CoreServices
  block/callback → libdispatch → CoreServices → `__LSServerMain+0x31c` → dyld.
- Disassembly proves the abort call: at `0x18178b38c` a `bl` goes through
  stub `0x186bda550` to `0x18f0def38` = `_abort`. That aborting function calls
  libsystem_containermanager's `container_query_create`,
  `container_query_set_class(…,10)`, `container_query_set_persona_unique_string`,
  `container_query_operation_set_flags(…,0x900000001)`, `get_single_result`,
  `get_path`, `copy_sandbox_token`, `get_last_error`, `error_copy_unlocalized_description`,
  and has several query/path/token failure branches that all end at the same
  `_abort`. This is a required-container-query failure path, not a dyld fault.
- The current root lacks `/usr/libexec/containermanagerd` and related
  container-manager daemon/plist, and Data lacks the container directories.
  That is the leading concrete repair candidate, but the exact failing API
  branch/error code and the exact daemon dependency were not captured; no
  functional fix or second boot was attempted in A4.4.
- `lsd` abort context is for the first `userabort` sample (PID14). Sixteen
  userabort lines were counted, but the helper intentionally stores only the
  first sample per service. The late-life observer buffer also overflowed:
  `Q5 ... count=12, dropped=11`; S0 l counters are late_changes=13,
  late_exits=7. No “complete lifecycle without loss” claim is made for A4.4.
- usermanagerd still only has `X1 u,8,131737,131737,86000000,6` → SIGABRT
  and S0 u two observed exit intervals (last=177518 ms). No U stack.

## Evidence

`evidence/` contains the full structured analysis, 19 complete frames,
abort address/symbol/path data, clean disassembly, events, timeline and
hash manifest. Raw io/status are intentionally local-size files; they are
not uploaded. The A4.3 dependency baseline is copied as-is for context
because Data and original components were not changed. No vendor binary,
OEM non-public file, secret, or token is uploaded.

The previous A4.3 archive remains untouched on its own branch.
