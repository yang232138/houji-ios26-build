"""A4.8.1: A4.7 baseline plus fixed-target abort probe, poll capture, CM/lsd stack, focused reports."""
import hashlib,json,struct,zlib,lzma,sys,os
from pathlib import Path
here=Path(__file__).resolve().parent
o=here.parents[1]/'outputs'
a41=here.parent/'a41'
w=Path('/mnt/d/Codex/2026-12-14/xiaomi-14-houji-soc-snapdragon-8/work')
sys.path.insert(0,str(w))
from houji_darwinboot_root import verify_root_file,verify_darwinboot_root
b=Path(sys.argv[1]).resolve()
assert __debug__ and b.parent==Path('/dev/shm') and b.name.startswith('houji-a481.') and not (b/'inputs').exists()
assert not (o/'resource-a481.img').exists() and not (o/'resource-a481.json').exists()
def js(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def sha(x):return hashlib.sha256(x).hexdigest()
def write(k,x):
    p=b/k;p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:f.write(x)
def unpack(path):
    a=path.read_bytes()
    def u(x,i):return struct.unpack_from('<I',x,i)[0]
    assert a[:8]==b'ANDROID!' and u(a,40)==4 and u(a,12)==0 and u(a,1580)==4096
    assert len(a)==8192+((u(a,8)+4095)&~4095)
    d=zlib.decompressobj(31); x=d.decompress(a[4096:4096+u(a,8)],71303169)
    assert d.eof and not d.unconsumed_tail and len(x)==71303168==struct.unpack_from('<Q',x,16)[0]
    return a[:8]+a[12:4096]+a[-4096:],x[:112],x[112:112+3145728],x[0x301000:],d.unused_data
art=here/'artifact'; receipt=js(art/'kernel-receipt.json'); target=js(here/'expected.json')
assert receipt['commit']==target['commit'] and receipt['source_sha256']==target['source_sha256']
kernel=(art/'kernel.macho').read_bytes(); assert sha(kernel)==receipt['kernel_sha256']
for k,h in target['source_sha256'].items():assert sha((here/'qualified'/k).read_text().encode())==h,k
ref=o/'houji-23g90-usb-fullvolume-stock-graphics-lsd1.img'; m=js(ref.with_suffix('.json')); p=m['postpack_host_checks']['payload']
image44=o/'resource-a47.img'; meta44=js(image44.with_suffix('.json')); assert sha(image44.read_bytes())=='beb671284096ded955c02cdc8c4cb4a92d5d23ac49e71d970910a28c65bf93c8'
a,h,fd44,fat44,dtb44=unpack(image44)
write('inputs/trace.dtb',dtb44); write('old.fd',fd44)
g44=js(here.parent/'a47/preflight.json'); off,n,_=g44['fat']['Payloads/cache-sample.lzma']; cache_sample=fat44[off:off+n]
assert sha(cache_sample)==meta44['postpack_host_checks']['payload']['files']['Payloads/cache-sample.lzma']
write('cache-sample.lzma',cache_sample)
sys45=here/'system-a481.hfs'; dat45=here/'data-a481.hfs'; root=sys45.read_bytes()+dat45.read_bytes()
hfs=js(here/'hfs.json'); wrapper=(here/'root-a481.lzma').read_bytes()
assert sha(sys45.read_bytes())==hfs['system']['sha256'] and sha(dat45.read_bytes())==hfs['data']['sha256']
assert sha(root)==hfs['hfs_sha256'] and '%08x'%zlib.crc32(root)==hfs['hfs_crc32'] and len(root)==hfs['hfs_bytes']
assert sha(wrapper)==hfs['compressed_sha256'] and len(wrapper)==hfs['compressed_bytes']
verify_root_file(here/'root.hfs',hfs)
write('root.hfs',root); write('root.lzma',wrapper); write('hfs.json',json.dumps(hfs,indent=2).encode())
newboot=here/'darwinboot-stage/darwinboot/Build/DarwinBoot/DEBUG_CLANGPDB/AARCH64/DarwinBoot.efi'
print('A4.8.1 DarwinBoot root binding',verify_darwinboot_root(newboot.read_bytes(),hfs))
write('darwinboot/build/DarwinBoot/DEBUG_CLANGPDB/AARCH64/DarwinBoot.efi',newboot.read_bytes())
write('inputs/kernel.macho',kernel); write('kernel-receipt.json',json.dumps(receipt).encode())
orig=w/'ufs-cache-usb-fullvolume300n-build'
for k in ('inputs/kernel.macho.adt.ramdisk1','inputs/unixnu.toml','full-hfsx-observer','cache-carrier.json','cache-sample.hfsx'):
    write(k,(orig/k).read_bytes())
# A4.1's trial needs the source entries added since the old in-tree trial list.
trial=(w/'houji_ufs_cache_trial.py').read_text()
key="    if receipt['source_sha256'] != expected:"
assert trial.count(key)==1
new_sources=sorted(set(target['source_sha256'])-set(p['ufs_cache_kernel']['source_sha256']))
trial=trial.replace(key,"    expected.update({k:hashlib.sha256((Path(__file__).parent/'qualified'/k).read_text().encode()).hexdigest() for k in "+repr(new_sources)+"})\n"+key)
write('houji_ufs_cache_trial.py',trial.encode())
for k in ('ufs-cache-trial-build/kernel-overlay-pac-diagnostics','qualified','pac-fullvolume300n'):
    (b/k).parent.mkdir(exist_ok=True)
    (b/k).symlink_to(here/'qualified')
write('patch-adt-ramdisk1.py',(w/'patch-adt-ramdisk1.py').read_bytes())
packer=(w/'pack-houji-ram-data.py').read_text(); key='    check_boot_args(new_args)'
assert packer.count(key)==1
write('pack.py',packer.replace(key,"    assert trial_seconds==300 and usb_cache\n    new_args += ' systrace=1 systrace_name=SpringBoard exception_log_max_pid=1000 ustacks=usermanagerd ustacks_at=220 ustacks_threads=1 ustacks_count=1 ustacks2=lsd'\n"+key).encode())
driver=(here.parent/'build-recovered-ram-disk-driver.sh').read_text()
driver=driver.replace('work="$root/ram-disk-historical-recovery"','work="$1/edk"')
write('driver.sh',driver.encode())
for k in ('HoujiRamDiskRecovery.dsc','check-recovered-ram-driver.py'):write(k,(here.parent/k).read_bytes())
print('A4.8 inputs staged: fixed-target poll helper/root, new kernel/boot args')
