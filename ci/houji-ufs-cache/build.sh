#!/usr/bin/env bash
set -euo pipefail

base="$RUNNER_TEMP/houji-public-ram"
sources="$GITHUB_WORKSPACE/ci/houji-ufs-cache"
evidence="$RUNNER_TEMP/houji-ufs-cache-evidence"
export XNU_SRC="$base/xnu" XNU_ARCH=arm64e MACHINE=HOUJI RC_DARWIN_KERNEL_VERSION=25.6.0
mkdir -p "$evidence"
bash "$GITHUB_WORKSPACE/ci/houji-public-ram/assemble.sh"
git -C "$XNU_SRC" apply --check "$sources/kernel-source.patch"
git -C "$XNU_SRC" apply "$sources/kernel-source.patch"
if [[ -f "$sources/usb-preflight.patch" ]]; then
  git -C "$XNU_SRC" apply --check "$sources/usb-preflight.patch"
  git -C "$XNU_SRC" apply "$sources/usb-preflight.patch"
  cp "$sources/HoujiUsbPreflight.h" "$XNU_SRC/iokit/Kernel/houji-ufs-root/"
fi
if [[ -f "$sources/usb-cache.patch" ]]; then
  git -C "$XNU_SRC" apply --check "$sources/usb-cache.patch"
  git -C "$XNU_SRC" apply "$sources/usb-cache.patch"
  for name in HoujiUsbCache.h HoujiUsbCacheTransport.h HoujiUsbCacheManifest.h \
              HoujiUsbLease.h HoujiUsbDmaLayout.h HoujiUsbDmaSession.h \
              houji-cache-stream.h houji-cache-stream.c \
              houji-cache-usb-wire.h houji-cache-usb-wire.c \
              houji-cache-usb-witness.h; do
    cp "$sources/$name" "$XNU_SRC/iokit/Kernel/houji-ufs-root/"
  done
  for name in houji_usb_debug.c houji_usb_protocol.h houji_usb_policy.h \
              houji_ram_upload.h houji_ram_upload.c houji_debug.c \
              houji_log_ring.h houji_upload_test_target.c; do
    cp "$sources/$name" "$XNU_SRC/bsd/dev/"
  done
  if ! grep -q 'bsd/dev/houji_usb_debug.c' "$XNU_SRC/bsd/conf/files"; then
    cat >> "$XNU_SRC/bsd/conf/files" <<'CONF'
# houji USB SID 0x40 read-only cache transport
bsd/dev/houji_usb_debug.c standard
bsd/dev/houji_ram_upload.c standard
bsd/dev/houji_debug.c standard
bsd/dev/houji_upload_test_target.c standard
CONF
  fi
fi
python3 "$sources/prepare.py" "$XNU_SRC"
python3 "$sources/pac-diagnostics.py" "$XNU_SRC"
python3 "$sources/xpc-trap-overlay.py" "$XNU_SRC"
python3 "$sources/display-stage-overlay.py" "$XNU_SRC"
python3 "$sources/a32_integrate.py" "$XNU_SRC"
python3 "$sources/a45-abort-regs-overlay.py" "$XNU_SRC"
sdk=$(xcrun --sdk macosx --show-sdk-path)
cp "$sdk/System/Library/Frameworks/Kernel.framework/Headers/IOKit/hid/IOHIDUsageTables.h" \
  "$XNU_SRC/iokit/Kernel/arm/hid/IOHIDUsageTables.h"
bash "$base/hakios/base/xnu-deps/setup.sh" --stage1
bash "$base/hakios/base/xnu-deps/setup.sh" --stage2
HOUJI_XNU="$XNU_SRC" HOUJI_REFERENCE="$base/hakios" \
  bash "$base/houji/tools/build-ios26-kernel.sh" --ram-only

kernel="$XNU_SRC/BUILD/obj/mach.development.houji"
python3 "$sources/receipt.py" "$XNU_SRC" "$kernel" "$sources" "$evidence"
cp "$kernel" "$evidence/kernel.macho"
