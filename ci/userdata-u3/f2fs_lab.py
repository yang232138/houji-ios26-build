"""Ordinary files only. Reuses U3.1.1 unit data, never mounts a block device."""
import hashlib
import json
from pathlib import Path
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import re

if len(sys.argv) != 3:
    raise SystemExit('python3 f2fs_lab.py SYNTHETIC_FIXTURE EMPTY_RESULTS')
base, results = map(lambda x: Path(x).resolve(strict=True), sys.argv[1:])
if not __debug__:
    raise RuntimeError('do not disable validation')
if not base.is_dir() or not results.is_dir():
    raise ValueError('provide a synthetic fixture directory and a separate result directory')
if (results/'f2-run.json').exists():
    raise FileExistsError('use a new result folder')
bin_dir = Path(os.environ.get('F2FS_TEST_BIN','/usr/sbin')).resolve(strict=True)
B = 4096
M = 1024**2
target = (512*42389760//59167227)//2*2
assert target == 366
bound = target*M//B
job = Path(tempfile.mkdtemp(prefix='u312-fs-',dir='/var/tmp'))
os.chdir(job)
print(job,flush=True)
def digest(p):
    with p.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def command(name, tool, *args, check=True, stdin=b''):
    assert tool in ['mkfs.f2fs','resize.f2fs','dump.f2fs','fsck.f2fs','sload.f2fs','defrag.f2fs']
    img=Path(args[-1])
    assert img.is_file() and not img.is_symlink() and img.resolve().parent==job
    with open(name+'.log','wb') as log:
        proc=subprocess.run([str(bin_dir/tool),*map(str,args)],input=stdin,stdout=log,stderr=subprocess.STDOUT,timeout=100)
    if check and proc.returncode:
        raise RuntimeError([name,proc.returncode,Path(name+'.log').read_text(errors='replace')[-320:]])
    return proc.returncode


def geometry(p):
    with p.open('rb') as f:
        h=[]
        for i in [1024,5120]:
            f.seek(i)
            sb=f.read(3072)
            assert struct.unpack_from('<I',sb)[0]==0xf2f52010
            h.append(struct.unpack_from('<Q',sb,36)[0])
        main=struct.unpack_from('<I',sb,92)[0]
        seg=1<<struct.unpack_from('<I',sb,20)[0]
        sec=struct.unpack_from('<I',sb,24)[0]
        flags=struct.unpack_from('<I',sb,2180)[0]
    return dict(blocks=h,features=hex(flags),segment_pages=seg,segments_per_section=sec,main=main)


def audit(name,img):
    before=digest(img)
    rc=command(name,'fsck.f2fs','-f','--dry-run',img,check=False)
    assert before==digest(img)
    msg=Path(name+'.log').read_text(errors='replace')
    return dict(rc=rc,clean=rc==0 and '[Fail]' not in msg and 'corrupted superblock' not in msg.lower() and
                '[FSCK]' in msg and msg.count('[Ok..]')>=9,read_only=True)


seed=base/'moved.fs'
if not seed.is_file() or seed.is_symlink() or seed.stat().st_size != 512*M:
    raise ValueError('expected a synthetic 512 MiB ordinary file')
for name in ('row%02d'%k for k in range(48)):
    entry=base/'source'/name
    if entry.is_symlink() or not entry.is_file() or entry.stat().st_size != M:
        raise ValueError('synthetic test tree mismatch')
if (base/'source').is_symlink() or len(list((base/'source').iterdir()))!=48:
    raise ValueError('unexpected entries')
original=digest(seed)
def clone(name):
    p=job/name
    shutil.copyfile(seed,p)
    assert digest(p)==original
    return p


def files(img,where):
    sandbox=job/where
    sandbox.mkdir()
    os.chdir(sandbox)
    tail=0
    for inode in range(7,55):
        command('inode'+str(inode),'dump.f2fs','-i',str(inode),img,stdin=b'y\n')
        msg=Path('inode'+str(inode)+'.log').read_text(errors='replace')
        address=int(re.search(r'i_addr\[0x3\].*? : (\d+)\]',msg)[1])
        tail+=int(address>=bound)
    tree=sandbox/'lost_found'
    hashes={p.name:digest(p) for p in tree.iterdir()}
    assert hashes=={p.name:digest(p) for p in (base/'source').iterdir()} and len(hashes)==48
    os.chdir(job)
    return dict(full_tree=len(hashes),first_block_beyond_cut=tail,
                tree_sha256=hashlib.sha256(json.dumps(hashes,sort_keys=True).encode()).hexdigest())


def shrink(name,p,sectors):
    return command(name,'resize.f2fs','-s','-t',str(sectors),p,check=False)


a=clone('trial.fs')
info=dict(geometry=geometry(a),original_sha256=original,target_mib=target,
          program_sha256=digest(bin_dir/'fsck.f2fs'),target_pages=bound)
assert info['geometry']['blocks']==[131072]*2
info['before']=files(a,'before')
assert info['before']['first_block_beyond_cut']>0
info['start_check']=audit('before-fsck',a)
print(info,flush=True)
assert info['start_check']['clean']
assert shrink('resize',a,bound*8)==0
info['after_geometry']=geometry(a)
print(info['after_geometry'],flush=True)
assert info['after_geometry']['blocks']==[bound]*2
with a.open('r+b') as f:
    f.truncate(bound*B)
info['new_sha256']=digest(a)
info['exit_check']=audit('after-fsck',a)
info['after']=files(a,'after')
assert info['exit_check']['clean'] and not info['after']['first_block_beyond_cut']
assert info['before']['tree_sha256']==info['after']['tree_sha256']
print(info['exit_check'],flush=True)
Path('working.json').write_text(json.dumps(info,indent=2))

def tree_check(img):
    name=img.stem+'-tree'
    command(name,'fsck.f2fs','-t','--dry-run',img)
    msg=Path(name+'.log').read_text(errors='replace')
    return len(set(re.findall(r'row[0-9]{2}',msg)))


info['directory_entries']=tree_check(a)
# Compare two physical superblocks, section geometry and a full inode dump after reopening.
for case,sectors in [('undersized',65536),('misaligned',bound*8+1),('source_size',131072*8)]:
    sample=clone(case+'.fs')
    rc=shrink(case,sample,sectors)
    info[case]=dict(exit_code=rc,unchanged=digest(sample)==original,
                    requested_sectors=sectors,actual_pages=geometry(sample)['blocks'],
                    admissible=False)
    print(case,info[case],flush=True)

# Positive space refusal: over 130 MiB of known non-sparse input cannot fit into 96 MiB.
dense=job/'dense'
dense.mkdir()
for idx in range(136):
    shutil.copyfile(base/'source'/('row%02d'%(idx%48)),dense/('p%03d'%idx))
too_full=job/'occupied.fs'
with too_full.open('xb') as f:
    f.truncate(512*M)
command('mk','mkfs.f2fs','-f',too_full)
command('seed','sload.f2fs','-f',dense,too_full)
assert audit('dense-fsck',too_full)['clean']
log=Path('dense-fsck.log').read_text(errors='replace')
valid=int(re.search(r'valid_block_count matching with CP.*?\[(0x[0-9a-fA-F]+)\]',log)[1],16)
assert valid>96*M//B
pre=digest(too_full)
full_rc=shrink('too_full',too_full,96*M//512)
info['insufficient']=dict(valid_blocks=valid,target_blocks=96*M//B,exit_code=full_rc,
    changed_on_failed_attempt=pre!=digest(too_full),admitted=False)
assert full_rc or geometry(too_full)['blocks']!=[96*M//B]*2
print(info['insufficient'],flush=True)

# Feature gate. Compression is outside the tested input profile.
other=job/'unknown.fs'
with other.open('xb') as f:
    f.truncate(512*M)
command('other','mkfs.f2fs','-f','-O','extra_attr,compression',other)
assert audit('other-fsck',other)['clean']
mask=int(geometry(other)['features'],16)
assert mask&0x2000 and mask & ~int(info['geometry']['features'],16)
info['unqualified_feature']=dict(mask=hex(mask),admitted=False,tool_shrink_attempted=False,
    cause='valid compression feature outside this tested mask; controller refusal only')
print('feature refused',flush=True)
# Crash the synthetic worker on first observed write, never run it on a live volume.
broken=clone('fault.fs')
starttime=broken.stat().st_mtime_ns
with open('partial.log','wb') as log:
    p=subprocess.Popen([str(bin_dir/'resize.f2fs'),'-s','-t',str(bound*8),str(broken)],
        stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
    start=time.monotonic()
    interrupted=False
    while p.poll() is None:
        if broken.stat().st_mtime_ns!=starttime:
            p.kill()
            interrupted=True
            break
        if time.monotonic()-start>6:
            p.kill()
            break
    rc=p.wait(timeout=5)
failedhash=digest(broken)
info['interruption']=dict(killed=interrupted,rc=rc,altered=failedhash!=original,
                         offline_check=audit('partial-check',broken),allow_resume=False)
assert interrupted and rc==-signal.SIGKILL and failedhash!=original
print(info['interruption'],flush=True)
recovered=clone('fresh-copy.fs')
info['reopen_rollback']=dict(matches=digest(recovered)==original,check=audit('rollback',recovered),
                             files=files(recovered,'readback'),dir_entries=tree_check(recovered))
assert info['reopen_rollback']['files']==info['before'] and info['reopen_rollback']['check']['clean']
assert digest(seed)==original
info.update(phone_use=False,mounted=False,encrypted_mapping=False,device_only_features='not tested',
            tool='host tool, identify by program_sha256',snapshot_recovery='fresh copy of unchanged synthetic file',
            examples='U3.1.1 fixture + U3.1.2 tests, unencrypted, synthetic only')
(results/'f2-run.json').write_text(json.dumps(info,indent=2))
print('PASS',info['directory_entries'],flush=True)
