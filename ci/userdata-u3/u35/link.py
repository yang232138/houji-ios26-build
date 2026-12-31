"""Fail on source-only, object-only or wrong-revision builds. Preserve address evidence."""
import hashlib,json,os,struct,subprocess,sys,zlib
from pathlib import Path

xnu,out=map(Path,sys.argv[1:])
ufs=xnu/'iokit/Kernel/houji-ufs-root'
binary=out/'kernel.macho'
k=binary.read_bytes()
meta=json.loads((out/'kernel-receipt.json').read_text())
digest=lambda b:hashlib.sha256(b).hexdigest()
assert meta['commit']==os.environ['GITHUB_SHA'] and digest(k)==meta['kernel_sha256']
assert struct.unpack_from('<IIII',k)[:2]==(0xfeedfacf,0x100000c)
assert (struct.unpack_from('<I',k,8)[0]&0xffffff)==2
for word in (b'u35 md5', b'Houji35ReadOnlyData',b'houji35_data_rdev',b'houji34_data_mode',
             b'houji34_data_device',b'/dev/md5',b'houji_u35'):
    assert word in k,word
def nm(*args):
    return subprocess.check_output(['xcrun','nm',*args,str(binary)],text=True)
symbols=nm('-n')
undef=nm('-u')
(out/'u35-addresses.txt').write_text(symbols)
(out/'u35-undefined.txt').write_text(undef)
assert not undef.strip(),undef[:320]
required=['_mdevadd_ops','_houji_ufs_root_attach','_houji35_data_rdev','_houji35_data_device','_houji35_data_mode']
addresses={}
for line in symbols.splitlines():
    fields=line.split()
    if len(fields)==3 and fields[2] in required:
        addresses[fields[2]]=fields[0]
assert set(required)==set(addresses),addresses
source=[ufs/p for p in ('Window35.hpp','Data.inc','ramblock_ref/PersistOverlay.h','U2Discovery.h',
        'HoujiUfsRead.cpp','Bind.inc','U2Probe.inc','U23State.inc','U23Restore.inc')]
source.extend([xnu/'bsd/dev/memdev.c',xnu/'bsd/kern/kern_sysctl.c',xnu/'bsd/dev/houji_usb_debug.c'])
assert (ufs/'HoujiUfsRead.cpp').read_text().count('#include "U2Probe.inc"')==1
assert '#include "Data.inc"' in (ufs/'U2Probe.inc').read_text()
assert 'devid == 5) && ops)' in (xnu/'bsd/dev/memdev.c').read_text()
maps=list((xnu/'BUILD').rglob('*houji*.map'))
proof=dict(commit=meta['commit'],run=meta['run_id'],sha256=digest(k),crc32='%08x'%zlib.crc32(k),
           size=len(k),raw_subtype=hex(struct.unpack_from('<I',k,8)[0]),symbols=addresses,
           sources={p.name:digest(p.read_bytes()) for p in source},undefined=0,
           address_source='linked Mach-O nlist',maps=[p.name for p in maps],
           hardware='NOT_RUN',mode='no grant producer; md5 read only')
(out/'u35-link.json').write_text(json.dumps(proof,indent=2)+'\n')
for i,p in enumerate(maps):
    (out/('u35-link-%d.map'%i)).write_bytes(p.read_bytes())
print(json.dumps(proof))
