# A4.6 — Persona Manifest seed, usermanagerd abort removed; lsd remains open

Baseline: `ci/resource-a45` at `69914938f0737cc1ae131ea9e906e5ba4547067b`.
One 300 s RAM-only fastboot boot (2026-12-25 05:17:20 armed; 05:17:49 boot
rc0; 05:23:32 Android auto-recovered). No flash/erase/persistent write and no
retry. A4.6 image: **52,744,192 B, SHA-256
`258d44fcd81f4af9cf12d78ff8c7fe827461bd938322d5a40b11c909bf648476`**.
A4.5 kernel was reused unchanged (commit `942e9e00…`, Actions run
51557962636, kernel SHA `1bf70777…`); **no new kernel build**.

## Persona root cause and functional fix

The original 23G90 usermanagerd loader `0x100093630` passes the CFString at
`0x1000dcce8` — exactly **`/private/var/keybags/persona.kb`** — to its read
call. On nil it logs "Failed to read persona manifest file from disk".
`0x100042f18` then returns false with out status **2 (Darwin ENOENT)** at
`0x100043918..24`; `0x10001e458` logs the errno and calls
`_abort_with_reason` at `0x10001ec48` with "Daemon failed to load persona
manifest." (the A4.5 stack return `0x10001ec4c`). A4.5 Data had neither
`/private/var/keybags` nor the file: no permission/content/kernel Persona/XPC
step was reached. This was not inferred from the message alone.

A4.6 adds only:

- `/private/var/keybags` (Data root `keybags`), uid0 gid0 0700
- `/private/var/keybags/persona.kb`, uid0 gid0 0600, **133 B** binary plist:
  `UsePersonaManifestVersion=1`, `UsePersonaGenerationID=1`,
  `UserPersonaDictionary={}`; SHA-256 `68a5d13f…0c286f`.

This is the K80 v23 first-boot recipe (`seed_persona_manifest` in
UniXNU-houji `build-ios26-userland.py`; audit persona.kb=133 B). No K80 user
UUIDs/containers/keys were copied. No usermanagerd/lsd/SpringBoard binary was
modified; no containermanagerd/containers were added; no query return or abort
was faked or bypassed.

## A4.6 run result

- V0 early `50486,0,0,0,0,1`, late `110069,16,0,16,0,1`: **usermanagerd
  userabort lines 0 at both snapshots**; all 16 are lsd. A4.5 was um 1/1.
- S0 u = state1 pid8 first91176 last230419 polls66 exits0 (A4.5 state2 exits1).
  X1 u = `0,0,0,0,0`. Therefore the original usermanagerd manifest-miss
  SIGABRT is gone. However no direct `Loaded persona manifest` /
  `USERMANAGERD SESSION SETUP DONE` log was captured, usersession.kb and
  /private/var/mobile/Library/UserManagement were still absent at report time;
  M4/M5 are recorded **PARTIAL**, not full session success.
- R0 pk = `r=0 sz=133 mode=600 uid=0 gid=0`; kd = `r=0 sz=102 mode=700`.
- **lsd still aborts through exactly the A4.4 CoreServices container-query
  stack** (10 normalized addresses identical; `_abort+0x94`, …,
  `__LSServerMain+0x31c`). A4.6 finally recovered the full detail:
  `lsd[13] pc=0x24f0f81d0 lr=0x1ff07d7dc sp=0x16f2e3220`; slide `0x1c1e0000`;
  PC = `___pthread_kill+8`, LR = `_pthread_kill+0x10c`. The
  `userabort_str` length was **0**; saved x20=0x10134b1d0 / x19=0x101349950.
  No domain/code/description and no query branch identification was obtained.
  The manifest fix is therefore **not sufficient** for lsd; common root cause
  remains unproven.
- Q5 = `171216,230419,66,0,34,0,0,0,0,0` (count34 dropped0); storage baseline
  intact: vfs2, md3 44/44/44/11 read/8,423,424 B, files_matched84, mismatch0;
  md2 5,771 grants, 0 failures/timeouts; all 5,946 requests paired, no pending.
- D1=D2: FB and IOSurface published=1 but opens/clients/attempts/creates/
  swaps/copies all zero. S0 s (PID9) alive to 230.4 s; S0 l state2,
  first172217 last221815, late_exits8. No desktop progress.
- A4.6 critical records were prioritized: C0 summary, V0, K detail/saved,
  V1/V2 both targets, then old records. The four R0 stat lines consumed time
  after which fd_report emitted only F0/X1/D1/D2/Q5/S0 and then `W! limit`;
  **W1/W2/W3 were not delivered** and their pageins/IPC data cannot be
  recovered from this run. This is a documented P3 tradeoff.

## A4.5 diagnostic corrections (important)

1. A4.5 did **not** consume 540 chars: V0+two stacks+TL6+TE0+TE3+partialTE4
   =465, 75 remained. The 300 s guest window ended while sending generic TE4.
2. A4.5's kernel overlay removed the original trailing `printf("\n")`;
   `userabort_detail` was appended to the `userabort:` header line and the old
   helper only parsed that line for the stack, so detail was never a text
   candidate. A4.6 did not rebuild the kernel; its helper explicitly reads
   `userabort_detail:` from the merged line and now retrieves it. The missing
   `userabort_str` is not this newline issue.

## Diagnostic test / verification

`tests/a46_critical_test.c` passes: merged-line detail extraction, no generic
systrace leak, max per-service payload 669 bytes/728 wire <=780 independent
budget, empty report 6 messages/100 chars, 200-line rapid-abort parse.
The compiler stage reproduced the A4.5 helper SHA `044a5d87…`; A4.6 helper is
SHA `e3e5d062…`, CDHash `bf64c8c7…`. fsck, HFS catalog (persona 133 B 0600,
dir0700), DarwinBoot CRC `52324c58`, firmware delta, preflight, gate (37 sha
entries), audit_after, root-verification are PASS. Root SHA `fc72d249…`,
system SHA `d8a5d740…`, data SHA `e588922f…`, root-lzma 42,535,812 B.

No vendor binary, private image, credential or device-specific user data is
included. A4.5 archive and kernel artifact remain untouched.
