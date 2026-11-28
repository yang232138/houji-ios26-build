#!/usr/bin/env bash
set -euo pipefail

xnu=${1:?Prepared XNU path is required}
build="$xnu/BUILD/obj"
kernel="$build/mach.development.houji"
linked="$build/DEVELOPMENT_ARM64_HOUJI/mach.development.houji.unstripped.noctf"
object=$(find "$build/DEVELOPMENT_ARM64_HOUJI/iokit" -type f \
    \( -name HoujiUfsRead.cpo -o -name HoujiUfsRead.o \))
test -f "$object"
test -s "$kernel"
test -s "$linked"
bsd_init=$(find "$build/DEVELOPMENT_ARM64_HOUJI/bsd" -type f -name bsd_init.o)
test -f "$bsd_init"
bsd_imports=$(xcrun nm -u -m "$bsd_init")
grep -E ' _houji26_ufs_exit_preflight$' <<< "$bsd_imports"

object_symbols=$(xcrun nm -m "$object")
kernel_symbols=$(xcrun nm -m "$linked")
print_text_symbol() {
    local symbol=$1
    awk -v symbol="$symbol" '$NF == symbol && /\(__TEXT(_EXEC)?,__text\)/ {print; found = 1} END {exit !found}'
}
for symbol in _houji26_ufs_capacity_from_handoff _houji26_ufs_gpt_from_handoff _houji26_ufs_exit_preflight; do
    print_text_symbol "$symbol" <<< "$object_symbols" || { echo "Object text symbol missing: $symbol" >&2; exit 1; }
    if ! print_text_symbol "$symbol" <<< "$kernel_symbols"; then
        printf '%s\n' "$kernel_symbols" | grep -F 'houji26_ufs_' || true
        echo "Linked text symbol missing: $symbol" >&2
        exit 1
    fi
done
python3 - "$object" "$linked" "$kernel" <<'PYTHON'
from pathlib import Path
import sys

for path in map(Path, sys.argv[1:]):
    blob = path.read_bytes()
    for marker in (b'houji_ufs_fw_sample\0', b'changed=%04x'):
        if marker not in blob:
            raise SystemExit(f'Missing same-boot sample support in {path}')
print('PASS: same-boot UFS sample reader present in the object and linked kernels')
PYTHON
shasum -a 256 "$object" "$linked" "$kernel"
echo 'PASS: UFS read and early queue preflight entry points linked into the 23G90 HOUJI kernel'
