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

## A4.1 bounded admission and observation (offline validation)

The A4 two-slot admission ring is retained. A third caller no longer gets an
immediate `EAGAIN`: it enters a per-volume, bounded FIFO of stack-resident
waiters (64 admitted requests per volume, including the two ring slots),
sleeps on the existing `IOLock` with one absolute 60-second deadline, and is
admitted by the same single-owner 3:1 arbiter. Interrupt context and callers
with preemption disabled are refused with `EDEADLK` before any admission.
A same-thread re-entry while that thread owns the wire is also refused.
Completing a transfer, an error, or a waiter timeout wakes all sleepers;
each waiter either owns the wire, is still in exactly one queue, or has left.
No heap object or pageable work is added on this path.

The 39-word extended status was expanded to 55 words. Each md2/md3 group now
records requests, admissions/dequeues, wait attempts, grants, full/reject
counts, current/peak depth, timed wait microseconds, timeouts, successful and
failed completions, the last errno, successful transfer bytes, and the first
successful transfer timestamp after phase 5 registration. Existing global
grant/read counters and the 16 base words remain. Status extensions stay
bounded to 24 ACKs; the host decoder checks the 20-bit file mask.

The read-open completion hook (after `vn_open_auth_finish` succeeded) records
only metadata for the 84 stock dyld cache files on readonly md2 at the
canonical mount point: name, expected byte size and a three-word bitmap.
There are no lookups, opens, mounts or policy changes from the observer.
Sampling also publishes md2 mount state independently of md3 registration.
This candidate does not yet claim a read-only md3 mount, a normal-file
access, or a visible frame; those remain separate milestones.

Host model tests (actual `enter31` fragment compiled against XNU-like lock
shims) cover single-volume compatibility, dual-volume saturation, steady
3:1 ordering, bounded admission, timeout cleanup, completion/timeout races,
error wakeup, duplicate completion, self-deadlock rejection, and the
non-sleepable context gate. They are offline evidence only; device code
compilation and a single RAM-only trial remain separate checks.

CI inputs only. Firmware or keys never enter this repository.

- public source revision: 98bc0960f96076de8e8d16efcfb0c0603b166b85
- scope: RAM-only single-CPU arm64e kernel and static PID1
