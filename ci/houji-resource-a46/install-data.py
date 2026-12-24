#!/usr/bin/env python3
"""A4.6: seed the K80-v23 first-boot persona manifest in a copy of A4.5 Data."""
from pathlib import Path
import plistlib, hashlib, json, os, shutil, subprocess, tempfile

ROOT = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6')
W = ROOT/'work/a46'
prior = ROOT/'work/a45/data.hfs'
dst = W/'data.hfs'
assert not dst.exists()
assert hashlib.sha256(prior.read_bytes()).hexdigest() == '7c881c13eead461749eaa1a95721d18d17d754280847caf6dabb6c3f89f751d6'
payload = plistlib.dumps({'UsePersonaManifestVersion': 1,
                          'UsePersonaGenerationID': 1,
                          'UserPersonaDictionary': {}},
                         fmt=plistlib.FMT_BINARY)
assert len(payload) == 133
(W/'persona.kb').write_bytes(payload)
shutil.copyfile(prior, dst)
mnt = Path(tempfile.mkdtemp(prefix='a46data.', dir='/tmp'))
subprocess.run(['mount','-t','hfsplus','-o','loop,rw',str(dst),str(mnt)],check=True)
try:
    kd = mnt/'keybags'
    pf = kd/'persona.kb'
    assert not kd.exists() and not kd.is_symlink()
    os.mkdir(kd, 0o700)
    os.chown(kd, 0, 0)
    os.chmod(kd, 0o700)
    with pf.open('xb') as f:
        f.write(payload); f.flush(); os.fsync(f.fileno())
    os.chown(pf, 0, 0)
    os.chmod(pf, 0o600)
    checks={}
    for p in (kd,pf):
        st=p.lstat(); checks[str(p.relative_to(mnt))]=dict(mode=oct(st.st_mode&0o7777),uid=st.st_uid,gid=st.st_gid,size=st.st_size,is_file=__import__('stat').S_ISREG(st.st_mode),is_dir=__import__('stat').S_ISDIR(st.st_mode))
    checks['persona_sha256']=hashlib.sha256(pf.read_bytes()).hexdigest()
    checks['persona_version']=plistlib.loads(pf.read_bytes())
finally:
    subprocess.run(['umount',str(mnt)],check=True); mnt.rmdir()
with (W/'fsck-data.log').open('w') as f:
    subprocess.run(['fsck.hfsplus','-fn',str(dst)],stdout=f,stderr=subprocess.STDOUT,check=True)
record=dict(data_sha256=hashlib.sha256(dst.read_bytes()).hexdigest(),data_bytes=dst.stat().st_size,
            prior_data_sha256=hashlib.sha256(prior.read_bytes()).hexdigest(),
            persona_sha256=hashlib.sha256(payload).hexdigest(),persona_bytes=len(payload),checks=checks)
(W/'data-seed.json').write_text(json.dumps(record,indent=2)+'\n')
print(json.dumps(record,indent=2))
