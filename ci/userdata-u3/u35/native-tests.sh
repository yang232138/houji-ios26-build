#!/bin/bash
set -euo pipefail
here=$1
dir=$2
mkdir -p "$dir"
python3 -B "$here/launcher.py" "$dir"
clang -std=c11 -O2 -Wall -Wextra -Werror "$dir/launch_policy.c" "$dir/launch_host_test.c" -o "$dir/policy-test"
"$dir/policy-test"
args=(-I"$here/../u34" -I"$here")
if [[ -d "${3:-/nonexistent}" ]]; then args=(-DU35_XNU_CALLBACKS -I"$3" "${args[@]}"); fi
clang++ -std=c++17 -O2 -Wall -Wextra -Werror -Wno-unused-function "${args[@]}" \
    "$here/driver_test.cpp" -o "$dir/driver-test"
"$dir/driver-test"
