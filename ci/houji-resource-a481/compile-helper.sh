#!/bin/bash
set -euo pipefail
# usage: compile-helper.sh <stage> <root.hfs> <outdir>
stage="$1"; rootimg="$2"; out="$3"
mkdir -p "$out"
mnt=$(mktemp -d /tmp/a46root.XXXXXX)
mount -t hfsplus -o loop,ro "$rootimg" "$mnt"
cleanup(){ mountpoint -q "$mnt" && umount "$mnt" || true; rmdir "$mnt" 2>/dev/null || true; }
trap cleanup EXIT
flags=(-target arm64-apple-ios26.6 -ffreestanding -fPIE -O2 -Wall -Wextra -Werror
  -DHOUJI_CACHE_RUNTIME_EMBEDDED -DHOUJI_UFS_CACHE_TRIAL
  -DHOUJI_STOCK_PID1_TRIAL -DHOUJI_STOCK_GRAPHICS_TRIAL -DHOUJI_STOCK_GRAPHICS_DEEP_TRIAL
  -DHOUJI_STOCK_DISPLAY_STAGE_TRIAL -DHOUJI_STOCK_USERSTATE_TRIAL
  -DHOUJI_STOCK_PREFS_TRIAL -DHOUJI_STOCK_PREFDIR_TRIAL
  -DHOUJI_STOCK_PREFTRACE_TRIAL -DHOUJI_STOCK_WAITIO_TRIAL
  -DHOUJI_STOCK_WAITLATE_TRIAL -DHOUJI_STOCK_LATE_LIFE_TRIAL)
clang "${flags[@]}" -I "$stage" -c "$stage/houji-ram-data-init2.c" -o "$out/houji-ram-data-init.o"
clang "${flags[@]}" -I "$stage" -c "$stage/houji-cache-runtime.c" -o "$out/houji-cache-runtime.o"
clang "${flags[@]}" -c "$stage/houji-cache-runtime-sha.c" -o "$out/houji-cache-runtime-sha.o"
ld64.lld -arch arm64 -platform_version ios 26.6 26.6 -pie -e _main -adhoc_codesign \
  -syslibroot "$mnt" -o "$out/launchd.houji-data" \
  "$out/houji-ram-data-init.o" "$out/houji-cache-runtime.o" "$out/houji-cache-runtime-sha.o" \
  "$mnt/usr/lib/libSystem.B.dylib"
sha256sum "$out/launchd.houji-data"
