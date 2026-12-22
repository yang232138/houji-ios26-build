# houji iOS 26 · resource-a32

This experimental branch builds the standalone arm64e kernel for houji on macOS 26
with Xcode 26.6. The baseline is commit 5cce5292ef775eb859615ec30b6de8b7ecc64e9d.
The build host is a macOS 26 Intel runner. The compiler target remains
arm64e/HOUJI, with the original link and PAC verification steps.
The kernel retains md2 and both original dyld witnesses. An optional 8 MiB
read-only resource carrier is eligible for slot 3 only after 32 chunk checks,
a whole-volume check and a serialized slot check. No app data is included.

This profile needs a matching v3 host. It uses fresh session identifiers,
one in-flight block and 3:1 arbitration under contention. Up to 16 ACKs may
carry a 64-byte observation trailer. Only the host-side status decoder
receives this trailer. No additional diagnostic reads are issued.
The mount observer is passive. Registration does not imply a mount or an
application launch. A lost session requires a fresh transport.

The workflow checks the standalone kernel and emits a build receipt.
This branch has no device boot step.

## A4 device observation

One RAM-only trial on houji used the kernel built at
`b41f3bb36b5ebb537d2f26b7c92e743168d31d60` with the 300-second return
timer. The host stopped serving at the first observed queue saturation.
Android returned automatically and reported boot completion. No retry ran.

| Check | Evidence before the stop |
| --- | --- |
| Dual-volume transport | v3 exchange and verified acknowledgements on both volumes |
| md2 | Registration and both witness reads, including the offset above 4 GiB. The host matched 464 acknowledged transfers. One final request was outstanding at shutdown. |
| HFSX and dyld | The first 158 offsets matched the working single-volume trace. Acknowledged blocks covered the starts of all 84 cache files. The mount receipt and per-file validation were unavailable. |
| Resource identity and registration | 32 of 32 blocks acknowledged in order. Phase 5 confirms the whole-volume check and registration as md3 with errno 0. |
| Resource access | Zero post-verification reads at the last snapshot. Neither VFS sample showed an md3 mount. No application file access was established. |
| Arbitration | 548 dyld grants, 33 resource grants including registration, 200 waits, 10 full-queue events, zero sampled timeouts or bad responses. Contended 3:1 fairness remains unverified. |
| Graphics | No late process or display frames arrived. Process state, surface creation, swaps and a visible iOS UI remain unverified. |

The per-volume waiting queue in [enter31](ci/houji-ufs-cache/a31_io.inc)
has two slots. When both are occupied, a healthy channel returns
`EAGAIN` to the next caller. The shared counter cannot identify the
affected caller or show how the upper layer handled the error.

The proposed next step is an offline pressure test of bounded admission
and error propagation, with separate counters per volume. Keep one block
in flight, the existing arbitration policy and all integrity checks.
Require separate evidence for a read-only mount, an ordinary file read,
and a visible frame before claiming those milestones.

CI inputs only. Firmware or keys never enter this repository.

- public source revision: 98bc0960f96076de8e8d16efcfb0c0603b166b85
- scope: RAM-only single-CPU arm64e kernel and static PID1
