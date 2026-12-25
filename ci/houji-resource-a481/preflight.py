"""Read-only independent final gate. Only the caller may publish a passing image."""
import hashlib,struct,sys,json,tomllib,subprocess,zlib,lzma
from pathlib import Path
here=Path(__file__).resolve().parent
out=here.parents[1]/'outputs'
b=Path(sys.argv[1])
assert __debug__
def sha(x):return hashlib.sha256(x).hexdigest()
def filehash(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def js(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def u(x,i):return struct.unpack_from('<I',x,i)[0]
def unpack(path):
    a=path.read_bytes()
    assert a[:8]==b'ANDROID!' and u(a,40)==4 and u(a,12)==0 and u(a,1580)==4096
    assert len(a)==8192+((u(a,8)+4095)&~4095)
    d=zlib.decompressobj(31)
    x=d.decompress(a[4096:4096+u(a,8)],71303169)
    assert d.eof and not d.unconsumed_tail and len(x)==71303168==struct.unpack_from('<Q',x,16)[0]
    return a[:8]+a[12:4096]+a[-4096:],x[:112],x[112:112+3145728],x[0x301000:],d.unused_data
def audit(fat):
    assert len(fat)==68153344 and struct.unpack_from('<HBHB',fat,11)==(512,2,32,2)
    assert u(fat,32)*512==len(fat) and u(fat,36)==516
    start=(32+1032)*512
    assert fat[16384:280576]==fat[280576:start]
    table=struct.unpack_from('<66026I',fat,16384)
    seen=set()
    def chain(c):
        first=c
        while c<0xffffff8:
            assert 2<=c<len(table) and c not in seen
            seen.add(c)
            last=c
            c=table[c]&0xfffffff
            assert c>=0xffffff8 or c==last+1
        return start+(first-2)*1024,(last-first+1)*1024
    dirs=[]
    content={}
    def visit(c):
        pos,span=chain(c)
        dirs.append(span)
        for i in range(pos,pos+span,32):
            entry=fat[i:i+32]
            if entry[0]==0:break
            if entry[0] in (46,229) or entry[11]&8:continue
            child=(int.from_bytes(entry[20:22],'little')<<16)|int.from_bytes(entry[26:28],'little')
            if entry[11]&16:visit(child);continue
            loc,alloc=chain(child)
            size=u(entry,28)
            assert alloc-1024<size<=alloc
            ident=sha(fat[loc:loc+size])
            assert ident not in content
            content[ident]=(loc,size,alloc)
    visit(u(fat,44))
    assert len(dirs)==5 and len(content)==6
    assert all(i in seen or table[i]==0 for i in range(2,len(table)))
    free=66024-len(seen)
    margin=len(fat)-(1<<20)-sum(x[1] for x in content.values())
    assert free>=0 and margin>0
    return content,free,margin
def normalize(data):
    x=bytearray(data)
    entropy=[]
    for name,n in [(b'houji,pac-entropy',80),(b'random-seed',256)]:
        s=name.ljust(32,b'\0')
        assert x.count(s)==1
        i=x.index(s)+36
        assert u(x,i-4)==n
        entropy.append(bytes(x[i:i+n]))
        assert all(any(x[j:j+16]) for j in range(i,i+n,16))
        x[i:i+n]=bytes(n)
    return x,entropy
ref=out/'resource-a47.img'
prior=js(ref.with_suffix('.json'))
pp=prior['postpack_host_checks']['payload']
img=b/'resource-a481.img'
meta=js(img.with_suffix('.json'))
p=js(b/'payload.json')
assert filehash(img)==meta['sha256']['image'] and not meta['hardware_tested']
a,h,fd,fat,dtb=unpack(img)
a0,h0,fd0,fat0,dtb0=unpack(ref)
assert (a,h,dtb)==(a0,h0,dtb0)
assert sha(fd0)==prior['sha256']['fd'] and sha(fd)==meta['sha256']['fd']
assert fd==(b/'SILICIUM_UEFI.fd').read_bytes()
delta=js(b/'fw.json')
assert delta['status']=='PASS' and delta['prior_firmware_sha256']==sha(fd0) and delta['candidate_firmware_sha256']==sha(fd)
assert sha(fat)==p['sha256']==meta['ramdisk_sha256']==filehash(b/'payload.img')
assert '%08x'%zlib.crc32(fat)==p['crc32']==meta['ram_payload_identity']['payload_crc32']
assert meta['ram_payload_identity']['status']=='PASS'
assert p['hfs']==js(b/'hfs.json') and p['hfs']!=pp['hfs']
assert p['boot_args']==pp['boot_args'].replace('ustacks_at=160','ustacks_at=220').replace(' applog=1','')+' ustacks2=lsd' and p['kernel_dram_window_bytes']==384<<20
assert all(t in p['boot_args'].split() for t in ('houji_trial_seconds=300','houji_return_recovery=1','houji_native_root=0','houji_ufs_cache_readonly=1','houji_usb_cache=1'))
assert p['files'].keys()==pp['files'].keys()
assert {k for k,v in p['files'].items() if pp['files'][k]!=v}=={'Payloads/kernel.macho','Payloads/kernel.macho.adt','Payloads/restore.lzma','Drivers/DarwinBoot.efi','EFI/UniXNU/unixnu.toml'}
f,free,margin=audit(fat)
assert set(p['files'].values())==set(f)
def get(k):
    pos,n,_=f[p['files'][k]]
    data=fat[pos:pos+n]
    assert subprocess.check_output(['mtype','-i',str(b/'payload.img'),'::/'+k])==data
    return data
for key in p['files']:get(key)
assert tomllib.loads(get('EFI/UniXNU/unixnu.toml').decode())['entry'][0]['args']==p['boot_args']
adt=normalize(get('Payloads/kernel.macho.adt'))
i=js(here.parent/'a47/preflight.json')['fat']['Payloads/kernel.macho.adt'][0]
old=normalize(fat0[i:i+10796])
assert adt[0]==old[0]
root=get('Payloads/restore.lzma')
assert root[:8]==b'HOUJILZ1'
assert p['embedded_restore_extent']['bytes']==len(root)==p['hfs']['compressed_bytes']
assert p['embedded_restore_extent']['sha256']==sha(root)==p['hfs']['compressed_sha256']
raw=lzma.decompress(root[8:],format=lzma.FORMAT_ALONE)
assert raw==(b/'root.hfs').read_bytes() and sha(raw)==p['hfs']['hfs_sha256']
assert '%08x'%zlib.crc32(raw)==p['hfs']['hfs_crc32']
assert sha(raw[:201326592])==p['hfs']['system']['sha256'] and sha(raw[201326592:])==p['hfs']['data']['sha256']
assert 'PASS: firmware decoder reproduced every byte' in (b/'decoder32/decoder-test.log').read_text()
r=js(here/'artifact/kernel-receipt.json')
exp=js(here/'expected.json')
assert p['ufs_cache_kernel']==r and sha(get('Payloads/kernel.macho'))==r['kernel_sha256']
assert all(r[k]==v for k,v in exp.items()) and r['smmu_bounded_aperture']
for entry in js(here.parent/'a31/baselines.json'):
    assert filehash(out/('houji-23g90-usb-fullvolume-stock-graphics-'+entry['name']+'.img'))==entry['sha256'].lower()
dyld=Path('/mnt/d/Codex/2026-12-14/xiaomi-14-houji-soc-snapdragon-8/outputs/houji-23g90-arm64e-dyld-cache-full.hfsx')
assert filehash(dyld)=='641ef64301efb09d49139fb04473c025263b5266d1ed4c4e4f7defb2830c272b'
assert filehash(out/'resource-a1-preferences.hfsx')=='54dc58268de649d22f565fbe565621e63c5f19bd736e82a2cf83a5a6576de209'
report=dict(result='PASS',image_sha256=filehash(img),image_bytes=img.stat().st_size,expanded=71303168,crc32=p['crc32'],
    ram_crc32=p['hfs']['hfs_crc32'],free_clusters=free,cluster_bytes=1024,guard_margin=margin,
    fat={k:f[h] for k,h in p['files'].items()},kernel=exp['commit'],boot_args=p['boot_args'],device_tested=False)
print(json.dumps(report,indent=2))
