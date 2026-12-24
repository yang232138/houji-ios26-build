from pathlib import Path
import shutil, subprocess, tempfile, os

W = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6/work/a45')
prior = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6/work/a44/system-a44.hfs')
dst = W / 'system-a45.hfs'
assert subprocess.check_output(['sha256sum', str(prior)], text=True).split()[0] == \
    '9242799461cf6498322bfe6fe96bfe0e3b925d6eebd15269bfc38636cfb58560'
assert not dst.exists()
shutil.copyfile(prior, dst)
mnt = Path(tempfile.mkdtemp(prefix='a45mnt.', dir='/tmp'))
subprocess.run(['mount', '-t', 'hfsplus', '-o', 'loop,rw', str(dst), str(mnt)], check=True)
try:
    target = mnt / 'Applications'
    assert target.is_dir() and not target.is_symlink()
    assert list(target.iterdir()) == []
    helper = mnt / 'usr/appleinternal/sbin/launchd.houji-data'
    assert helper.is_file()
    old = helper.read_bytes()
    assert len(old) == 104896
    shutil.copyfile(W / 'launchd.houji-data.a45', helper)
    os.chown(helper, 0, 0)
    os.chmod(helper, 0o755)
    st = os.stat(helper)
    print('helper', st.st_uid, st.st_gid, oct(st.st_mode & 0o7777), st.st_size)
finally:
    subprocess.run(['umount', str(mnt)], check=True)
    mnt.rmdir()
with (W / 'fsck-a45.log').open('w') as f:
    subprocess.run(['fsck.hfsplus', '-fn', str(dst)], stdout=f, stderr=subprocess.STDOUT, check=True)
print((W / 'fsck-a45.log').read_text())
print('new system sha', subprocess.check_output(['sha256sum', str(dst)], text=True).split()[0])
