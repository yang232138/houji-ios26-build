# Vendored RamBlock persistent-overlay header

`PersistOverlay.h` and `LICENSE` are unmodified copies from the generic
RamBlock component (`https://github.com/UniXNU/RamBlock.git`), commit
`847e7207056bd9d2b93543b43cc272fdf6ebf57d` (the revision locked by UniXNU's
component catalog; the older K80 reference commit noted in its history is no
longer reachable from the public repository).

The header is licensed BSD-2-Clause-Patent (see `LICENSE`) and defines only the
seed-relative `SHNGDATA` window format: 64-byte header, CRC-protected presence
bitmap, page run write ordering, and explicit reset semantics.  It contains no
SM8650 address, LBA, UFS transport, seed image or device identity.

Only this generic header is vendored.  `NativeRamBlock.cpp` and the K80 UFS
binding are not copied; the U3.4 adapter (`data_store_policy.*`) is host-side
policy, not an XNU-compiled driver.
