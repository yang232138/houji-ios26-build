from pathlib import Path
import shutil, subprocess, tempfile, os, hashlib

W = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6/work/a46')
prior = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6/work/a45/system-a45.hfs')
dst = W / 'system-a46.hfs'
assert hashlib.sha256(prior.read_bytes()).hexdigest() == 'f19230c115439bdc355d0a640bcad72abc22fd807861fda114f690b4f86319c8'
assert not dst.exists()
shutil.copyfile(prior, dst)
mnt = Path(tempfile.mkdtemp(prefix='a46mnt.', dir='/tmp'))
subprocess.run(['mount', '-t', 'hfsplus', '-o', 'loop,rw', str(dst), str(mnt)], check=True)
try:
    target = mnt / 'Applications'
    assert target.is_dir() and not target.is_symlink() and list(target.iterdir()) == []
    helper = mnt / 'usr/appleinternal/sbin/launchd.houji-data'
    assert helper.is_file()
    old = helper.read_bytes()
    assert len(old) == 104832
    shutil.copyfile(W / 'helper-build/launchd.houji-data', helper)
    os.chown(helper, 0, 0); os.chmod(helper, 0o755)
    st = os.stat(helper)
    assert st.st_size == 105008 and hashlib.sha256(helper.read_bytes()).hexdigest() == hashlib.sha256((W/'helper-build/launchd.houji-data').read_bytes()).hexdigest()
    print('helper', st.st_uid, st.st_gid, oct(st.st_mode & 0o7777), st.st_size)
finally:
    subprocess.run(['umount', str(mnt)], check=True); mnt.rmdir()
with (W / 'fsck-a46.log').open('w') as f:
    subprocess.run(['fsck.hfsplus', '-fn', str(dst)], stdout=f, stderr=subprocess.STDOUT, check=True)
print((W / 'fsck-a46.log').read_text())
print('new system sha', hashlib.sha256(dst.read_bytes()).hexdigest())
