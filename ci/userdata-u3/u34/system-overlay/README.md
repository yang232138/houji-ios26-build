# U3.4 System overlay proposal (source only)

This directory contains only the one-line `redwood/etc/rc` replacement:

    exec /redwood/sbin/houji34-launch

It is proposed for a future, separately reviewed System overlay.  It has not
been installed into any candidate image and has not been booted.

The launcher executable belongs at `/redwood/sbin/houji34-launch` (mode 0755,
root:root).  Its source is in the parent directory (`houji34-launch.c`,
`launch_policy.c`, `launch_policy.h`, `libmini/`), but no launcher binary is
committed here.

**Current build gate:** the available Linux LLVM linker cannot emit a static
arm64e Mach-O.  `build_launcher.sh` produces an object-level arm64e build that
links only as a non-static ARM64 file with `LC_LOAD_DYLINKER`, which is not
deployable.  A build with a suitable Apple toolchain, plus signature-policy
review and a real boot test, remains required before this overlay can be used.
The U3.2 deployment and Recovery gates remain BLOCKED.
