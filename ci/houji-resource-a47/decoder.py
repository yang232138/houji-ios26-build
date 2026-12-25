"""Bind only the standalone decoder test header to the verified original driver."""
from pathlib import Path
import json,sys,re,zlib
from houji_darwinboot_root import verify_root_file,verify_darwinboot_root
b,template=map(Path,sys.argv[1:])
spec=json.loads((b/'hfs.json').read_text())
verify_root_file(b/'root.hfs',spec)
driver=(b/'darwinboot/build/DarwinBoot/DEBUG_CLANGPDB/AARCH64/DarwinBoot.efi').read_bytes()
crc=verify_darwinboot_root(driver,spec)['crc32']
assert crc==spec['hfs_crc32']
source=(template/'HoujiRecoveryRamdisk.h').read_text()
for part,n in [('RECOVERY',226492416),('SYSTEM',201326592),('DATA',25165824)]:
    assert f'#define HOUJI_{part}_HFS_BYTES {n}U' in source.splitlines()
pat=r'(?m)^(#define HOUJI_RECOVERY_HFS_CRC32 )0x[0-9a-fA-F]+U$'
print('test header before',re.search(pat,source)[0], 'compiled lsd1',crc)
text,n=re.subn(pat,r'\g<1>0x'+crc+'U',source)
assert n==1
dest=b/'codec-input'
dest.mkdir()
for k in ['root.hfs','root.lzma']:(dest/k).symlink_to(b/k)
d=dest/'darwinboot/DarwinBootPkg/Driver'
d.mkdir(parents=True)
for p in template.glob('*.h'):
    if p.name!='HoujiRecoveryRamdisk.h':(d/p.name).symlink_to(p)
(d/'HoujiRecoveryRamdisk.h').write_text(text)
