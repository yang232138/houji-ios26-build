#!/usr/bin/env bash
set -euo pipefail
here=$1
dir=$2
ufs=${3:-}
u3=${4:-$(cd "$here/.." && pwd)}
mkdir -p "$dir"
include=(-I"$here")
if [[ -n "$ufs" && -d "$ufs" ]]; then include=(-I"$ufs" "${include[@]}"); fi

clang++ -std=c++17 -O2 -Wall -Wextra -Werror -Wno-unused-function \
    "${include[@]}" "$here/seed_provider_test.cpp" -o "$dir/seed-provider-test"
"$dir/seed-provider-test"
clang++ -std=c++17 -O2 -pthread -Wall -Wextra -Werror -Wno-unused-function \
    "${include[@]}" "$here/sparse_data_test.cpp" -o "$dir/sparse-data-test"
"$dir/sparse-data-test"
clang++ -std=c++17 -O2 -Wall -Wextra -Werror -Wno-unused-function \
    "${include[@]}" "$here/data_callback_test.cpp" -o "$dir/data-callback-test"
"$dir/data-callback-test"
clang++ -std=c++17 -O2 -Wall -Wextra -Werror \
    -I"$here" "$here/early_log_test.cpp" -o "$dir/early-log-test"
"$dir/early-log-test"
python3 -B "$here/test_identity.py"
python3 -B "$here/test_cdc.py"

# Inherited U3.4/U3.5 host tests and the U3.1.2 synthetic CDC regression.
bash "$u3/u35/native-tests.sh" "$u3/u35" "$dir/u35" "$ufs"
python3 -B "$u3/cdc_test.py"
