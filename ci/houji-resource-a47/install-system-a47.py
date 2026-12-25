#!/usr/bin/env python3
"""A4.7: replace helper and add the original same-build containermanagerd closure."""
from pathlib import Path
import hashlib, json, os, shutil, stat, subprocess, tempfile

ROOT = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6')
W = ROOT/'work/a47'
prior = ROOT/'work/a46/system-a46.hfs'
dst = W/'system-a47.hfs'
assert hashlib.sha256(prior.read_bytes()).hexdigest() == 'd8a5d74026ef0afef5696d16378dccccd88ce67cb1a211a2f13c11056b430b59'
assert not dst.exists()
shutil.copyfile(prior, dst)
closure = json.loads((W/'donor-closure.json').read_text())
mnt = Path(tempfile.mkdtemp(prefix='a47sys.', dir='/tmp'))
subprocess.run(['mount', '-t', 'hfsplus', '-o', 'loop,rw', str(dst), str(mnt)], check=True)
files = []
try:
    helper = mnt/'usr/appleinternal/sbin/launchd.houji-data'
    assert helper.is_file() and not helper.is_symlink()
    old = helper.read_bytes()
    assert len(old) == 105008
    assert hashlib.sha256(old).hexdigest() == 'e3e5d06268ea644ecdcc5dc51e5ad5dfafbfc41ac75de1ac750b94b435b3779b'
    shutil.copyfile(W/'helper-build/launchd.houji-data', helper)
    os.chown(helper, 0, 0); os.chmod(helper, 0o755)
    assert hashlib.sha256(helper.read_bytes()).hexdigest() == hashlib.sha256((W/'helper-build/launchd.houji-data').read_bytes()).hexdigest()
    for name, meta in sorted(closure.items(), key=lambda kv: (len(Path(kv[0]).parts), kv[0])):
        if meta['kind'] == 'missing':
            continue
        rel = name.lstrip('/')
        p = mnt/rel
        if meta['kind'] == 'directory':
            assert not p.is_symlink()
            if not p.exists():
                p.mkdir()
            assert p.is_dir()
            os.chown(p, 0, 0); os.chmod(p, 0o755)
            files.append(dict(path=name, kind='directory'))
        elif meta['kind'] == 'file':
            src = Path('/mnt/hfsx')/rel
            assert src.is_file()
            assert p.parent.is_dir()
            assert not p.exists() and not p.is_symlink()
            shutil.copyfile(src, p)
            os.chown(p, 0, 0); os.chmod(p, int(meta['mode'], 8))
            b = p.read_bytes()
            assert hashlib.sha256(b).hexdigest() == meta['sha256'], (name, meta['sha256'])
            files.append(dict(path=name, kind='file', bytes=len(b), sha256=meta['sha256']))
finally:
    subprocess.run(['umount', str(mnt)], check=True); mnt.rmdir()
with (W/'fsck-system-a47.log').open('w') as f:
    subprocess.run(['fsck.hfsplus', '-fn', str(dst)], stdout=f, stderr=subprocess.STDOUT, check=True)
record = dict(
    system_sha256=hashlib.sha256(dst.read_bytes()).hexdigest(),
    system_bytes=dst.stat().st_size,
    prior_system_sha256=hashlib.sha256(prior.read_bytes()).hexdigest(),
    helper_sha256=hashlib.sha256((W/'helper-build/launchd.houji-data').read_bytes()).hexdigest(),
    helper_bytes=(W/'helper-build/launchd.houji-data').stat().st_size,
    container_manager_files=files,
    donor_and_missing=closure,
)
(W/'system-install.json').write_text(json.dumps(record, indent=2)+'\n')
print(json.dumps({k:v for k,v in record.items() if k not in ('container_manager_files','donor_and_missing')}, indent=2))
print('closure files', sum(x['kind']=='file' for x in files), 'dirs', sum(x['kind']=='directory' for x in files))
