#!/usr/bin/env python3
"""A4.7: add only empty container/installd directory skeleton to a copy of A4.6 Data."""
from pathlib import Path
import hashlib, json, os, shutil, stat, subprocess, tempfile

ROOT = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6')
W = ROOT/'work/a47'
prior = ROOT/'work/a46/data.hfs'
dst = W/'data-a47.hfs'
assert hashlib.sha256(prior.read_bytes()).hexdigest() == 'e588922fa8ea1b01808b3e45a801ced801b9deaa18332e2969f54425274cc5d3'
assert not dst.exists()
shutil.copyfile(prior, dst)
# These are empty directories, not copied user/device data.  Owner/mode are
# explicit experimental settings informed by prior attempts and the K80
# directory list; they are not claimed to be original Data metadata.
dirs = [
    ('containers', 0, 0, 0o755),
    ('containers/Data', 0, 0, 0o755),
    ('containers/Data/System', 0, 0, 0o755),
    ('containers/Data/Application', 0, 0, 0o755),
    ('containers/Shared', 0, 0, 0o755),
    ('containers/Shared/SystemGroup', 0, 0, 0o755),
    ('containers/Shared/SystemGroup/systemgroup.com.apple.installcoordinationd', 0, 0, 0o755),
    ('mobile/Containers', 501, 501, 0o755),
    ('mobile/Containers/Bundle', 501, 501, 0o755),
    ('mobile/Containers/Data', 501, 501, 0o755),
    ('mobile/Containers/Data/Application', 501, 501, 0o755),
    ('installd', 33, 33, 0o755),
    ('installd/Library', 33, 33, 0o755),
    ('installd/Library/Caches', 33, 33, 0o755),
    ('empty', 0, 0, 0o755),
    ('Library', 0, 0, 0o755),
    ('Library/Caches', 0, 0, 0o755),
    ('Library/Caches/com.apple.containermanagerd', 0, 0, 0o755),
    ('mobile/Library/Caches', 501, 501, 0o755),
    ('mobile/Library/Logs', 501, 501, 0o755),
    ('root/Library', 0, 0, 0o755),
    ('root/Library/MobileContainerManager', 0, 0, 0o755),
    ('root/Library/MobileContainerManager/System', 0, 0, 0o755),
]
mnt = Path(tempfile.mkdtemp(prefix='a47data.', dir='/tmp'))
subprocess.run(['mount', '-t', 'hfsplus', '-o', 'loop,rw', str(dst), str(mnt)], check=True)
made = []
try:
    before = hashlib.sha256((mnt/'keybags/persona.kb').read_bytes()).hexdigest()
    for rel, uid, gid, mode in sorted(dirs, key=lambda x: len(Path(x[0]).parts)):
        p = mnt/rel
        assert not p.is_symlink()
        assert not p.exists(), ('unexpected existing', rel)
        p.mkdir()
        os.chown(p, uid, gid); os.chmod(p, mode)
        st = p.lstat(); made.append(dict(path='/private/var/'+rel, uid=st.st_uid, gid=st.st_gid, mode=oct(st.st_mode & 0o7777)))
    after = hashlib.sha256((mnt/'keybags/persona.kb').read_bytes()).hexdigest()
    assert before == after
finally:
    subprocess.run(['umount', str(mnt)], check=True); mnt.rmdir()
with (W/'fsck-data-a47.log').open('w') as f:
    subprocess.run(['fsck.hfsplus', '-fn', str(dst)], stdout=f, stderr=subprocess.STDOUT, check=True)
record = dict(
    data_sha256=hashlib.sha256(dst.read_bytes()).hexdigest(),
    data_bytes=dst.stat().st_size,
    prior_data_sha256=hashlib.sha256(prior.read_bytes()).hexdigest(),
    persona_sha256=after,
    added_empty_directories=made,
    metadata_caveat='owner/mode are explicit experimental settings; original Data metadata is not available',
)
(W/'data-install.json').write_text(json.dumps(record, indent=2)+'\n')
print(json.dumps(record, indent=2))
