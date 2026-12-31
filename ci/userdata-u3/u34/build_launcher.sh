#!/usr/bin/env bash
# Host/Linux structural build of the U3.4 launcher.
#
# This produces an OBJECT-level arm64e build with ld64.lld.  LLVM 21's
# ld64.lld does not implement arm64e authenticated-pointer output or static
# (no-dyld) Mach-O: it emits ARM64 ALL and LC_LOAD_DYLINKER.  Therefore the
# default output is for Mach-O inspection only and is NOT deployable.  Use an
# Apple ld64/Xcode toolchain for a real static arm64e executable and audit the
# result before any device work.  Set REQUIRE_DEPLOYABLE=1 to make this script
# fail unless its own audit says the linked file could be deployed.
set -euo pipefail
cd "$(dirname "$0")"

CC=${CC:-clang}
LD=${LD:-ld64.lld}
TARGET=${TARGET:-arm64e-apple-ios26.0}
ARCH=${ARCH:-arm64e}
OUT=${OUT:-build/houji34-launch}
OBJ=${OBJ_DIR:-build/obj}
OBJDUMP=${LLVM_OBJDUMP:-llvm-objdump}
NM=${LLVM_NM:-llvm-nm}
mkdir -p "$(dirname "$OUT")" "$OBJ"

CFLAGS=(-target "$TARGET" -O2 -ffreestanding -fno-builtin -fno-stack-protector
        -fno-common -nostdlib -Ilibmini -I.)
"$CC" "${CFLAGS[@]}" -c libmini/mini.c -o "$OBJ/mini.o"
"$CC" "${CFLAGS[@]}" -c libmini/start.S -o "$OBJ/start.o"
"$CC" "${CFLAGS[@]}" -c launch_policy.c -o "$OBJ/launch_policy.o"
"$CC" "${CFLAGS[@]}" -c houji34-launch.c -o "$OBJ/houji34-launch.o"
"$LD" -arch "$ARCH" -platform_version ios 26.0 26.0 -e _start -adhoc_codesign \
    -o "$OUT" "$OBJ/start.o" "$OBJ/mini.o" "$OBJ/launch_policy.o" "$OBJ/houji34-launch.o"

headers=$("$OBJDUMP" --macho --private-headers "$OUT")
undefined=$("$NM" -u "$OUT" || true)
problems=()
if grep -q 'LC_LOAD_DYLINKER' <<<"$headers"; then
    problems+=("LC_LOAD_DYLINKER present (not a static Mach-O)")
fi
if ! grep -Eq 'ARM64[[:space:]]+E' <<<"$headers"; then
    problems+=("header is not ARM64 E (arm64e subtype)")
fi
if ! grep -q 'LC_CODE_SIGNATURE' <<<"$headers"; then
    problems+=("no LC_CODE_SIGNATURE")
fi
if ! grep -q 'platform ios' <<<"$headers"; then
    problems+=("no iOS platform load command")
fi
if [ -n "$undefined" ]; then
    problems+=("undefined symbols present")
fi
if ! grep -Eq 'LC_MAIN|LC_UNIXTHREAD' <<<"$headers"; then
    problems+=("no entry point load command")
fi

echo "built: $OUT"
"$NM" "$OUT" | grep -E ' (_start|_main|___mini_start)$' || true
if [ "${#problems[@]}" -eq 0 ]; then
    echo "audit: DEPLOYABLE_CANDIDATE (still needs boot-chain, signature-policy and device testing)"
    exit 0
fi
echo "audit: NOT_DEPLOYABLE for this host-only artifact:"
printf '  - %s\n' "${problems[@]}"
echo "  ld64.lld object compile is arm64e; its link output is not a static arm64e Mach-O."
if [ "${REQUIRE_DEPLOYABLE:-0}" = "1" ]; then
    exit 1
fi
