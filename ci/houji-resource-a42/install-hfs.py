from pathlib import Path
import shutil, subprocess, tempfile, os

W = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6/work/a42')
orig = W / 'system.hfs'
dst = W / 'system-a42.hfs'
assert orig.exists()
assert subprocess.check_output(['sha256sum', str(orig)], text=True).split()[0] == \
    'f1c7f2e752e550bd95d77c1119ff5229f4c2c9eda438dac8d6ada84f91d46419'
shutil.copyfile(orig, dst)
mnt = Path(tempfile.mkdtemp(prefix='a42mnt.', dir='/tmp'))
subprocess.run(['mount', '-t', 'hfsplus', '-o', 'loop,rw', str(dst), str(mnt)], check=True)
try:
    target = mnt / 'Applications'
    assert not target.exists() and not target.is_symlink()
    target.mkdir()
    os.chown(target, 0, 80)
    os.chmod(target, 0o775)
    helper = mnt / 'usr/appleinternal/sbin/launchd.houji-data'
    assert helper.is_file()
    shutil.copyfile(W / 'launchd.houji-data.a42', helper)
    os.chown(helper, 0, 0)
    os.chmod(helper, 0o755)
    st = os.stat(helper)
    print('helper', st.st_uid, st.st_gid, oct(st.st_mode & 0o7777), st.st_size)
    print('Applications', os.stat(target).st_uid, os.stat(target).st_gid,
          oct(os.stat(target).st_mode & 0o7777))
finally:
    subprocess.run(['umount', str(mnt)], check=True)
    mnt.rmdir()
with (W / 'fsck-a42.log').open('w') as f:
    subprocess.run(['fsck.hfsplus', '-fn', str(dst)], stdout=f, stderr=subprocess.STDOUT, check=True)
print((W / 'fsck-a42.log').read_text())
print('new system sha', subprocess.check_output(['sha256sum', str(dst)], text=True).split()[0])
