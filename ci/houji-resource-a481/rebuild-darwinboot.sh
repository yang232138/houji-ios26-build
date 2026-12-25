#!/bin/bash
set -euo pipefail
cd /mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6/work/a481/darwinboot-stage/darwinboot
export WORKSPACE="$PWD"
export PACKAGES_PATH="$PWD:/var/tmp/houji-toolchain-recovery-20261218/mu_basecore:/var/tmp/houji-toolchain-recovery-20261218/unixnu-pinned/package"
export EDK_TOOLS_PATH=/var/tmp/houji-toolchain-recovery-20261218/mu_basecore/BaseTools
export PYTHON_COMMAND=python3
export PATH="$EDK_TOOLS_PATH/BinWrappers/PosixLike:$PATH"
build -a AARCH64 -t CLANGPDB -b DEBUG -p DarwinBootPkg/DarwinBoot.dsc
sha256sum build/DarwinBoot/DEBUG_CLANGPDB/AARCH64/DarwinBoot.efi
