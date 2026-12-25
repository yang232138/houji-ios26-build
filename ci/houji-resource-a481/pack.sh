#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
here=$PWD
out=$(realpath ../../outputs)
old=/mnt/d/Codex/2026-12-14/xiaomi-14-houji-soc-snapdragon-8/work
recovery=/var/tmp/houji-toolchain-recovery-20261218
prior=$recovery/packer-baseline-inputs
test ! -e "$out/resource-a481.img"
test ! -e "$out/resource-a481.json"
test -s artifact/kernel.macho && test -s artifact/kernel-receipt.json || exit 2
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$old" HOUJI_STOCK_PREFDIR_TRIAL=1
export HOUJI_EDK2_ROOT="$recovery/mu_basecore" HOUJI_DECODER_TEST_SOURCE="$recovery/statusfix5-decoder-check/check-hfs-decoder.c"
if [[ -f scratch.txt ]] && [[ -d "$(cat scratch.txt)" ]]; then
 b=$(cat scratch.txt)
 [[ "$b" =~ ^/dev/shm/houji-a481\.[[:alnum:]]{6}$ ]] && [[ ! -L "$b" ]] || exit 2
else
 b=$(mktemp -d /dev/shm/houji-a481.XXXXXX)
fi
echo "$b" | tee scratch.txt
export TMPDIR="$b"
exec > >(tee -a "$here/pack.log") 2>&1
if [[ ! -e "$b/payload.json" ]]; then
 python3 pack_input.py "$b"
 python3 "$b/pack.py" "$b" --memory-window-mib 384 --ufs-cache-kernel-receipt "$b/kernel-receipt.json" --payload-capacity-bytes 68153344
fi
cmp "$b/inputs/kernel.macho" artifact/kernel.macho
if [[ ! -e "$b/codec-input" ]]; then
 python3 decoder.py "$b" "$recovery/latelife-payload-fit/darwinboot/DarwinBootPkg/Driver"
fi
if ! grep -qs 'PASS: firmware decoder reproduced every byte' "$b/decoder32/decoder-test.log"; then
 bash ../check-rebound-decoder.sh "$b/decoder32" "$b/codec-input" "$old"
fi
if [[ ! -s "$b/HoujiRamDiskDxe.efi" ]]; then bash "$b/driver.sh" "$b"; fi
cp "$b/edk/build.log" "$here/driver.log"
if [[ ! -s "$b/SILICIUM_UEFI.fd" ]]; then python3 ../rebuild-recovered-graphics-fv.py "$b"; fi
python3 ../check-graphics-firmware-delta.py "$b/old.fd" "$b/SILICIUM_UEFI.fd" > "$b/fw.json"
cmp "$b/inputs/trace.dtb" "$prior/trace.dtb"
edk="$b/pack-uefi/Build/houjiPkg/DEBUG_CLANGPDB"
mkdir -p "$edk/FV" "$edk/AARCH64"
cp -a "$prior/Resources" "$prior/BootShim" "$b/pack-uefi/"
cp "$b/SILICIUM_UEFI.fd" "$edk/FV/"
cp "$b/HoujiRamDiskDxe.efi" "$edk/AARCH64/"
if [[ ! -e "$b/resource-a481.img" ]]; then
 python3 "$recovery/pack-uefi-restored.py" --uefi "$b/pack-uefi" --dtb "$b/inputs/trace.dtb" --ramdisk "$b/payload.img" --payload-in-image --expanded-limit 0x4400000 --output "$b/resource-a481.img"
fi
cp "$b/payload.json" "$here/payload-current.json"
python3 preflight.py "$b" | tee "$here/preflight.json"
python3 - "$b" "$out" <<'PY'
from pathlib import Path
import json,sys,hashlib
b,o=map(Path,sys.argv[1:])
report=json.loads(Path('preflight.json').read_text())
data=(b/'resource-a481.img').read_bytes()
assert report['result']=='PASS' and hashlib.sha256(data).hexdigest()==report['image_sha256']
m=json.loads((b/'resource-a481.json').read_text())
m.update(status='offline-image-checks-passed',single_use_private_trial=True,postpack_host_checks=dict(payload=json.loads((b/'payload.json').read_text()),preflight=report))
with (o/'resource-a481.json').open('x') as f:json.dump(m,f,indent=2)
with (o/'resource-a481.img').open('xb') as f:f.write(data)
assert (o/'resource-a481.img').read_bytes()==data
PY
cp "$b/fw.json" "$here/firmware-delta.json"
sha256sum "$out/resource-a481.img"
