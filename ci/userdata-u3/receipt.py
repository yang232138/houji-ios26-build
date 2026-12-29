"""Additional U2 acceptance over the original arm64e receipt."""
from pathlib import Path
from hashlib import sha256
import json
import os
import struct
import sys

here = Path(__file__).resolve().parent
xnu, out = map(Path, sys.argv[1:])
kernel = (out/'kernel.macho').read_bytes()
meta = out/'kernel-receipt.json'
receipt = json.loads(meta.read_text())
if receipt['commit'] != os.environ['GITHUB_SHA'] or sha256(kernel).hexdigest() != receipt['kernel_sha256']:
    raise SystemExit('U2 binary/commit mismatch')
if (struct.unpack_from('<I',kernel,8)[0] & 0xffffff) != 2:
    raise SystemExit('arm64e required')
for name in [b'houji_u2_run', b'capacity lun=0', b'backup_table=', b'u31 identity', b'houji_u31', b'u31 registration', b'U2 %08x', b'table-pair', b'power copy=', b'inactive power mode', b'wake issued=', b'active unconfirmed']:
    if name not in kernel:
        raise SystemExit('U2 linked marker absent: '+str(name))
ufs = xnu / 'iokit/Kernel/houji-ufs-root'
sources = [ufs/f for f in ('U1Range.h','U2Discovery.h','U2Probe.inc','U22Power.h','U23State.inc','U23Restore.inc','RootCommands.h',
                            'HoujiUfsRead.cpp','HoujiGptCheck.h','HoujiStockGpt.h')]
sources += [xnu/'bsd/dev/houji_usb_debug.c',here/'overlay.py',here.parent/'userdata-u2'/'frozen.json',ufs/'Bind.inc',ufs/'RootWindow.h',xnu/'bsd/dev/memdev.c',here/'test.cpp']
if len(set(x.name for x in sources)) != len(sources):
    raise SystemExit('ambiguous input')
receipt["u2"] = dict(discovery=True, access="LUN0-GPT-only; md4 pins empty", usb="CDC bulk IN",
                     kernel_bytes=len(kernel), linked_markers=12,
                     inputs={f.name:sha256(f.read_bytes()).hexdigest() for f in sources})
meta.write_text(json.dumps(receipt, indent=2)+'\n')
print("U2: full arm64e kernel entry and native RO probe linked")
