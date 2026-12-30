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
for name in [b'houji_u2_run', b'capacity lun=0', b'backup_table=', b'gpt311 round=', b'piece round=', b'sealed round=', b'power copy=', b'wake issued=', b'pmbr-io', b'U2 %08x']:
    if name not in kernel:
        raise SystemExit('missing U3.1.1 marker: '+str(name))
for marker in [b'houji_u31',b'u31 registration']:
    if marker in kernel:
        raise SystemExit('unexpected root selector')
ufs = xnu / 'iokit/Kernel/houji-ufs-root'
sources = [ufs/f for f in ('U1Range.h','U2Discovery.h','U2Probe.inc','U22Power.h','U23State.inc','U23Restore.inc','RootCommands.h',
                            'HoujiUfsRead.cpp','HoujiGptCheck.h','HoujiStockGpt.h')]
sources += [xnu/'bsd/dev/houji_usb_debug.c',here/'gpt_overlay.py',
            here.parent/'userdata-u2'/'overlay.py',here.parent/'userdata-u2'/'frozen.json',
            ufs/'U311Export.inc', here/'gpt_build.sh']
if len(set(x.name for x in sources)) != len(sources):
    raise SystemExit('ambiguous input')
receipt["u2"] = dict(discovery=True, access="LUN0-validated-GPT-plus-PMBR", usb="CDC bulk IN",
                     kernel_bytes=len(kernel), linked_markers=10,
                     inputs={f.name:sha256(f.read_bytes()).hexdigest() for f in sources})
meta.write_text(json.dumps(receipt, indent=2)+'\n')
print("U2: full arm64e kernel entry and native RO probe linked")
