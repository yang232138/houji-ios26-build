#!/usr/bin/env bash
# U3.4 host-only regression entry point.  Run on Linux/WSL (root enables the
# 64 MiB synthetic HFSX test).  No candidate image, mount or device is opened.
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1
TMP=$(mktemp -d /var/tmp/houji34-host-tests.XXXXXX)
trap 'rm -rf "$TMP"' EXIT

echo "== seed_tool synthetic-tree tests =="
python3 test_seed_tool.py

echo "== launch_policy host tests =="
gcc -std=c11 -O2 -Wall -Wextra -Werror -o "$TMP/launch-host-test" \
    launch_policy.c launch_host_test.c
"$TMP/launch-host-test"

echo "== DataStore host tests =="
g++ -std=c++17 -O2 -Wall -Wextra -Werror -o "$TMP/data-store-host-test" \
    data_store_policy.cpp data_store_host_test.cpp
"$TMP/data-store-host-test"

if [ "${RUN_HFSX:-auto}" != "0" ] && [ "$(id -u)" = "0" ] && [ -x /sbin/mkfs.hfsplus ]; then
    echo "== disposable 64 MiB synthetic HFSX overlay test =="
    python3 test_hfsx_overlay.py \
        --classification data-path-classification.json \
        --tar u34-data-dirs.tar \
        --json "$TMP/hfsx.json" >/dev/null
    python3 - "$TMP/hfsx.json" <<'PY'
import json, sys
j = json.load(open(sys.argv[1], encoding="utf-8"))
assert j["ok"] is True, j.get("error")
assert j["steps"]["verify_after_overlay"]["ok"] is True
assert j["steps"]["verify_readonly_remount"]["ok"] is True
assert j["steps"]["fsck_readonly"]["ok"] is True
print("synthetic HFSX: ok; fsck clean; read-only remount verify passed")
PY
else
    echo "synthetic HFSX test skipped (needs root + /sbin/mkfs.hfsplus)"
fi

echo "ALL HOST TESTS PASSED"
