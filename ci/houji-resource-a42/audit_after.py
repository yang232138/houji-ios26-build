"""Check publication on Windows separately from the WSL packer."""
import json,hashlib,struct,zlib,zipfile,subprocess,difflib
from pathlib import Path
r=Path(__file__).resolve().parent
o=r.parents[1]/'outputs'
def sha(b):return hashlib.sha256(b).hexdigest()
def load(p):return json.loads(p.read_text(encoding='utf-8-sig'))
j=load(o/'resource-a42.json')
b=(o/'resource-a42.img').read_bytes()
f=load(r/'preflight.json')
assert __debug__ and sha(b)==j['sha256']['image']==f['image_sha256'] and f['result']=='PASS'
data=zlib.decompress(b[4096:],31)
assert len(data)==68*1024*1024 and len(data)==j['decompressed_image_bytes']
fat=data[j['embedded_payload_offset']:]
assert sha(fat)==j['ramdisk_sha256'] and '%08x'%zlib.crc32(fat)==f['crc32']
p,n,sz=f['fat']['Payloads/kernel.macho']
k=fat[p:p+n]
a=load(r/'artifact/kernel-receipt.json')
assert k==(r/'artifact/kernel.macho').read_bytes() and sha(k)==a['kernel_sha256']
assert a['source_sha256']==load(r/'expected.json')['source_sha256']
cm=load(r/'commit-map.json')
assert a['commit']==load(r/'expected.json')['commit']==cm['remote_commit']
assert cm['local_tree']==cm['remote_tree']==subprocess.check_output(['git','-C',r.parent/'a41/repo','rev-parse','HEAD^{tree}']).decode().strip()
assert not subprocess.check_output(['git','-C',r.parent/'a41/repo','status','--porcelain'])
a1=load(o/'resource-a1-host.json')['volume']
assert bytes.fromhex(a1['sha256']) in k and b''.join(map(bytes.fromhex,a1['chunks'])) in k
assert bytes.fromhex('641ef64301efb09d49139fb04473c025263b5266d1ed4c4e4f7defb2830c272b') in k
pos=32
symbols={}
undefined=[]
for _ in range(struct.unpack_from('<I',k,16)[0]):
    c,l=struct.unpack_from('<II',k,pos)
    if c==2:
        off,count,st,_=struct.unpack_from('<IIII',k,pos+8)
        for i in range(count):
            idx,t,sect,desc,v=struct.unpack_from('<IBBHQ',k,off+i*16)
            if idx and not (t&0xe0):
                name=k[st+idx:k.index(0,st+idx)].decode(errors='replace')
                if (t&14)==0 and t&1:undefined.append(name)
                if v and any(x in name for x in ('a31_register_resource','a32_sample','a32_words','a31_add_body','mdevadd_ops','mdevremoveall','houji_usb_cache_receive','houji_usb_cache_transmit','mdevlookup','prepare31','nativeUsbCacheTransfer')):
                    symbols[name]=hex(v)
    pos+=l
assert not undefined and '_a31_register_resource' in symbols and '_houji_usb_cache_receive' in symbols
for item in load(r.parent/'a31/baselines.json'):
    assert sha((o/('houji-23g90-usb-fullvolume-stock-graphics-'+item['name']+'.img')).read_bytes())==item['sha256'].lower()
diff=[]
for src,dest in [(r.parent/'a41/target/bsd/dev/memdev.c',r.parent/'a41/qualified/memdev.c'),(r.parent/'a41/host/peer.py',r/'host/peer.py'),*[(r.parent/'a41/host'/name,r/'host'/name) for name in ['bridge.py','collect.py','check.py']]]:
    diff+=difflib.unified_diff(src.read_text().splitlines(True) if src else [],dest.read_text().splitlines(True),str(src.relative_to(r.parent)) if src else '/dev/null',str(dest.relative_to(r.parent)))
(r/'local-source.diff').write_text(''.join(diff),encoding='utf8',newline='\n')
report=dict(status='PASS',image_sha256=sha(b),kernel_sha256=sha(k),source_entries=len(a['source_sha256']),undefined=undefined,symbols=symbols,resource_digests=32,commit=a['commit'],run_id=a['run_id'],baselines=3)
(r/'post-publish.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
