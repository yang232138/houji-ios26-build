#!/usr/bin/env bash
set -euo pipefail
# Reuse the frozen XNU assembly, toolchain setup and receipt steps.
export U2_SOURCE="$GITHUB_WORKSPACE/ci/userdata-u3"
base="$GITHUB_WORKSPACE/ci/houji-ufs-cache/build.sh"
shim="$RUNNER_TEMP/ufs-u2-compile.sh"
python3 - "$base" "$shim" <<'PY'
from pathlib import Path
import sys
src, dst = map(Path,sys.argv[1:])
build = src.read_text()
hook = 'python3 "$sources/a32_integrate.py" "$XNU_SRC"'
if build.count(hook) != 1:
    raise SystemExit("wrong baseline")
build = build.replace(hook, hook + '\npython3 -B "$U2_SOURCE/../userdata-u2/overlay.py" "$XNU_SRC"\npython3 -B "$U2_SOURCE/overlay.py" "$XNU_SRC"\npython3 -B "$U2_SOURCE/u35/overlay.py" "$XNU_SRC"\npython3 -B "$U2_SOURCE/u36/overlay.py" "$XNU_SRC"')
dst.write_text(build)
PY
bash "$shim"
python3 -B "$U2_SOURCE/receipt.py" "$RUNNER_TEMP/houji-public-ram/xnu" "$RUNNER_TEMP/houji-ufs-cache-evidence"

xnu="$RUNNER_TEMP/houji-public-ram/xnu"
evidence="$RUNNER_TEMP/houji-ufs-cache-evidence"
bash "$U2_SOURCE/u35/native-tests.sh" "$U2_SOURCE/u35" "$RUNNER_TEMP/u36-host" "$xnu/iokit/Kernel/houji-ufs-root"
python3 -B "$U2_SOURCE/u36/link.py" "$xnu" "$evidence"
