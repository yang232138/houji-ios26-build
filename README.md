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
This branch has no device boot step. No on-device results are claimed.

CI inputs only. Firmware or keys never enter this repository.

- public source revision: 98bc0960f96076de8e8d16efcfb0c0603b166b85
- scope: RAM-only single-CPU arm64e kernel and static PID1
