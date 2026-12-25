#!/usr/bin/env python3
from pathlib import Path
import hashlib, json, os, shutil, subprocess, tempfile

ROOT = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6')
W = ROOT/'work/a48'
prior = ROOT/'work/a47/system-a47.hfs'
dst = W/'system-a48.hfs'
assert hashlib.sha256(prior.read_bytes()).hexdigest() == '2b7d5d3d0401aa92963edee2fa8971232f306f7d03f26cb69825f16c6e41048a'
assert not dst.exists()
shutil.copyfile(prior, dst)
mnt = Path(tempfile.mkdtemp(prefix='a48sys.', dir='/tmp'))
subprocess.run(['mount', '-t', 'hfsplus', '-o', 'loop,rw', str(dst), str(mnt)], check=True)
try:
    helper = mnt/'usr/appleinternal/sbin/launchd.houji-data'
    old = helper.read_bytes()
    assert len(old) == 105232
    assert hashlib.sha256(old).hexdigest() == '3056188ed7484b737341060b515abf0ee632b44c6200a97bf72a8614bf8f8844'
    shutil.copyfile(W/'helper-build/launchd.houji-data', helper)
    os.chown(helper, 0, 0); os.chmod(helper, 0o755)
    assert hashlib.sha256(helper.read_bytes()).hexdigest() == '8ab5b7e833923fd41e467c11fc1d48da658f84c438da47488028de19b61c750f'
finally:
    subprocess.run(['umount', str(mnt)], check=True); mnt.rmdir()
with (W/'fsck-system-a48.log').open('w') as f:
    subprocess.run(['fsck.hfsplus', '-fn', str(dst)], stdout=f, stderr=subprocess.STDOUT, check=True)
rec = dict(system_sha256=hashlib.sha256(dst.read_bytes()).hexdigest(), system_bytes=dst.stat().st_size,
           prior_system_sha256=hashlib.sha256(prior.read_bytes()).hexdigest(),
           helper_sha256=hashlib.sha256((W/'helper-build/launchd.houji-data').read_bytes()).hexdigest(),
           helper_bytes=(W/'helper-build/launchd.houji-data').stat().st_size)
(W/'system-install.json').write_text(json.dumps(rec, indent=2)+'\n')
print(json.dumps(rec, indent=2))
