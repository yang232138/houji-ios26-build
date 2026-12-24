# A4.5 — usermanagerd crash stack captured; lsd error text still missing

This directory archives the single A4.5 RAM-only run, the A4.5 helper source,
the diagnostic-only kernel overlay, and the summarized evidence. A4.4
(`ci/resource-a44` tip `b2974ad2…`) is the baseline. No functional userland
fix was attempted: no persona fabrication, no container-query fabrication,
no fake XPC/Mach service, no abort skip, no container directory or
containermanagerd addition.

## Kernel diagnostic overlay

The A4.1 arm64e kernel tree (parent commit
`2ac003ff624239acba2ac87f043e8c03d8c546b0`) was rebuilt once on branch
`ci/resource-a45-kernel` at commit
`942e9e00b68691677162cb6c9abf66251d79e29d`, Actions run **51557962636**.
`a45-abort-regs-overlay.py` adds, for the first `user_abort_trace` of
lsd / usermanagerd only:

- `userabort_detail: <name>[<pid>] pc=… lr=… sp=…`
- `userabort_saved: … x20=… x19=…`, read from the caller-saved slots in
  `_abort`'s stack frame (depth-1 fp−16/−8)
- `userabort_str: … "<bounded copyinstr of saved x20>"`, only when 512-byte
  copyinstr is printable (UTF-8 bytes replaced with `?`)

It changes no signal/return/abort control flow. The kernel SHA-256 is
`1bf707774fa4943f20bbc795adb890eff2098a48fedeb996f04266c6eb46a2e8`; the
source-hash receipt, expected hashes, independent preflight and gate all
passed. `exception_log_max_pid=1000` was added to the boot args and both
early/late V0 records report `exception_log_seen=1`.

## What was actually obtained

- The helper captured kmsg twice: after the early observer and after the
  late observer. V0:
  `52979,0,1,1,0,1;114988,17,1,18,0,1`.
- **usermanagerd PID 8 stack** (first exit trace):
  `V1E u,8,f2fc000,5` / `V2E u,8,24223d640,102d4ec4c,102d86df8,103148c1c,0`.
  Applying an usermanagerd slide of `0x2d30000` gives
  `0x10001ec4c` = return after `0x10001ec48: bl _abort_with_reason` in
  function `0x10001e458` (the instruction sets `x2` to the literal
  `"Daemon failed to load persona manifest."`, `w0=2,w1=6,x3=0`).
  Frame 2 is `0x100056df8` = return after `0x100056df4: bl 0x10001e458`
  in function `0x100056ae0`, next to `"USERMANAGERD SESSION SETUP DONE"`.
  Frame 3 does not map into the executable at that slide; frame 4 is zero.
  See `evidence/usermanagerd-stack.json`.
- **lsd**: V0 late has lsd_lines=17. Only `TL6 userabort_saved: lsd[14]
  x20=0x1010727e0 x19=0x1010719a0` was received. No `userabort_str` or
  `userabort_detail` line was transmitted; the 540-character budget ran out
  in partial `TE4` (a SpringBoard systrace line), at ~296.8 s. The container
  error return value/domain/code/description is therefore **not established**.
  K80's INVALID_PERSONA remains a hypothesis, not a result of this run.
- **Q5 dropped=11 fixed**: late-life capacity 12→64; Q5 is
  `151467,230158,83,0,23,0,0,1,0,2` = count 23, dropped 0 (A4.4 was 12/11).
- `exception_log_max_pid` effect: early/late kmsg 52,979 / 114,988 bytes
  (A4.4 late 103,958; +11,030, ~10.6%, not isolated to this switch alone).

## Runtime and limitations

- One 300 s RAM-only fastboot boot only (boot rc 0; Android recovered with
  boot_completed=1; no flash/erase/persistent write; no retry).
- Requests 5,773: 5,772 paired, 1 pending (request 5773) at collector stop;
  status has 20 complete frames plus one partial TE4 frame (request 5601).
  Resource ACK 32, stats 18, last sample 293,979. md3 stayed vfs=2 / 44
  grants / 11 reads / 8,423,424 B; md2 5,506 grants / 5,505 completed;
  failures/timeouts/rejections/queue_full=0; 84 files matched, mismatch 0.
- D1=D2: framebuffer/surface published=1 but all opens/clients/attempts/
  creates/swaps/copies=0. backboardd/runningboardd show no progress; no
  first FB open/IOSurface client/create evidence.
- No functional fix was made. The exact manifest-load errno/path for
  usermanagerd, the lsd container error, a common root cause, and SpringBoard
  initialization remain open.

## Evidence

`evidence/` contains analysis.json, all-frames.json (including the partial
TE4), usermanagerd-stack.json, events.jsonl, timeline.jsonl and sha256.txt.
Local raw io/status and the image stay in the run outputs. No vendor binary,
OEM non-public file, secret or token is uploaded. A4.4's archive remains
unchanged on its own branch.
