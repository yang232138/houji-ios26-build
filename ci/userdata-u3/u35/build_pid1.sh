#!/bin/bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
here=$(cd "$(dirname "$0")" && pwd)
build="$RUNNER_TEMP/pid1-work"
dest="$RUNNER_TEMP/u35-proof"
mkdir -p "$build" "$dest"
python3 -B "$here/launcher.py" "$build"
cd "$build"
bash "$here/native-tests.sh" "$here" "$build" "${1:-}"
if [[ $(uname) != Darwin ]]; then exit 0; fi
sdk=$(xcrun --sdk iphoneos --show-sdk-path)
cc=$(xcrun --sdk iphoneos -f clang)
"$cc" --version | head -1
xcodebuild -version
xcrun --sdk iphoneos --show-sdk-version
target=arm64e-apple-ios26.0
sources=(mini.c launch_policy.c houji34-launch.c start.S)
objs=(start.o mini.o launch_policy.o houji34-launch.o)
: > "$dest/launcher.txt"
for file in "${sources[@]}"; do
  "$cc" -target "$target" -isysroot "$sdk" -Oz -ffreestanding -fno-common \
    -fno-builtin -fno-stack-protector -fvisibility=default -c "$file" -o "${file%.*}.o"
  file "${file%.*}.o" | tee -a "$dest/launcher.txt"
  xcrun otool -hv "${file%.*}.o" >> "$dest/launcher.txt"
done
check() {
  local name="$1" entry="$2" kind="$3"
  codesign -f -s - --identifier "org.unixnu.houji35.$kind" --timestamp=none "$name" || return 1
  cp "$name" "$dest/$name.candidate" || return 1
  codesign --verify --strict --verbose=2 "$name" || return 1
  codesign -dv --verbose=4 "$name" 2>&1 | tee -a "$dest/launcher.txt"
  xcrun otool -hv "$name" | tee -a "$dest/launcher.txt"
  xcrun otool -l "$name" > "$dest/$kind.commands"
  xcrun nm -n "$name" > "$dest/$kind.nm" || return 1
  xcrun nm -u "$name" > "$dest/$kind.undefined" || return 1
  local pc
  pc=$(awk -v e="$entry" '$NF==e && $(NF-1)~/[tT]/ {print $1}' "$dest/$kind.nm")
  test -n "$pc" || return 1
  if [[ "$kind" == static ]]; then
    test ! -s "$dest/$kind.undefined" || return 1
  fi
  python3 -B "$here/macho.py" "$name" "$kind" "$pc" > "$dest/$kind.json" || return 1
  cp "$name" "$dest/$name"
  echo "PASS U35 $kind signed arm64e" | tee -a "$dest/launcher.txt"
}
# Separate links: a no-dyld LC_UNIXTHREAD variant for development XNU and
# an SDK LC_MAIN variant for the post-init environment with dyld. No rewriting.
for linker in -ld_classic -ld_new; do
  if xcrun --sdk iphoneos ld "$linker" -arch arm64e -static -e _start \
     -platform_version ios 26.0 "$(xcrun --sdk iphoneos --show-sdk-version)" \
     -map "$dest/static.map" -o pid1-static "${objs[@]}" &&
     check pid1-static _start static; then break; fi
done
"$cc" -target "$target" -isysroot "$sdk" -DU35_LIBSYSTEM -c start.S -o dyn.o
"$cc" -target "$target" -isysroot "$sdk" -Wl,-map,"$dest/dynamic.map" \
    -Wl,-e,_main -Wl,-pie -o pid1-dynamic dyn.o mini.o launch_policy.o houji34-launch.o
check pid1-dynamic _main dynamic
# Real path on the installed System uses dyld after init, never a loader in the kernel.
cp "$dest/pid1-dynamic" "$dest/houji35-launch"
codesign --verify --strict "$dest/houji35-launch"
