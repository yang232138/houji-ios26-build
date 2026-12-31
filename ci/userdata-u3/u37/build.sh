#!/usr/bin/env bash
set -euo pipefail
# Reuse the frozen XNU assembly, toolchain setup and receipt steps.
export U2_SOURCE="$GITHUB_WORKSPACE/ci/userdata-u3"
base="$GITHUB_WORKSPACE/ci/houji-ufs-cache/build.sh"
shim="$RUNNER_TEMP/ufs-u3.7-compile.sh"
python3 - "$base" "$shim" <<'PY'
from pathlib import Path
import sys
src, dst = map(Path, sys.argv[1:])
build = src.read_text()
hook = 'python3 "$sources/a32_integrate.py" "$XNU_SRC"'
if build.count(hook) != 1:
    raise SystemExit("wrong baseline")
overlays = ('\npython3 -B "$U2_SOURCE/../userdata-u2/overlay.py" "$XNU_SRC"'
            '\npython3 -B "$U2_SOURCE/overlay.py" "$XNU_SRC"'
            '\npython3 -B "$U2_SOURCE/u35/overlay.py" "$XNU_SRC"'
            '\npython3 -B "$U2_SOURCE/u36/overlay.py" "$XNU_SRC"'
            '\npython3 -B "$U2_SOURCE/u37/overlay.py" "$XNU_SRC" "$XNU_SRC"')
dst.write_text(build.replace(hook, hook + overlays))
PY
bash "$shim"
python3 -B "$U2_SOURCE/receipt.py" "$RUNNER_TEMP/houji-public-ram/xnu" \
    "$RUNNER_TEMP/houji-ufs-cache-evidence"

xnu="$RUNNER_TEMP/houji-public-ram/xnu"
evidence="$RUNNER_TEMP/houji-ufs-cache-evidence"
bash "$U2_SOURCE/u37/native-tests.sh" "$U2_SOURCE/u37" "$RUNNER_TEMP/u37-host" \
    "$xnu/iokit/Kernel/houji-ufs-root" "$U2_SOURCE"
python3 -B "$U2_SOURCE/u37/link.py" "$xnu" "$evidence"
