"""Offline UEFI loader payload rehearsal. Reuse a private historical manifest.
No device, filesystem mount, deployable boot image, or firmware writes."""
import json,os,hashlib,struct,sys,zlib,io,subprocess,tempfile,gzip
from pathlib import Path

sha=lambda blob:hashlib.sha256(blob).hexdigest()
crc=lambda blob:'%08x'%zlib.crc32(blob)
read=lambda p:json.loads(p.read_text(encoding='utf-8-sig'))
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

def rehearsal(baseline,new,work):
    old=baseline/'resource-u311.img'
    proof=read(baseline/'preflight.json')
    assert proof['result']=='PASS' and sha(old.read_bytes())==proof['image_sha256']
    header,h,fd,fat,dtb=unpack(old)
    assert len(fd)==3145728 and len(fat)==68153344
    previous,free,margin=audit(fat)
    paths=proof['fat']
    k='Payloads/kernel.macho'
    assert len(paths)==6 and len(previous)==6
    def members(blob,table):
        return {name:blob[row[0]:row[0]+row[1]] for name,row in table.items()}
    files=members(fat,paths)
    assert {sha(b) for b in files.values()}==set(previous)
    assert files[k]==(baseline/'artifact/kernel.macho').read_bytes()
    data=new.read_bytes()
    assert sha(data)==read(new.with_name('kernel-receipt.json'))['kernel_sha256']
    changed=len(data)-len(files[k])
    print('Baseline, delta, guard after substitution:',len(files[k]),changed,margin-changed)
    assert 0<len(data)<=384<<20 and margin>changed, 'UEFI reserved margin'
    files[k]=data
    # Keep all nonkernel files identical, including the reference's ADT and
    # legacy args. Zero-based proof of fit only: no install path or phone target.
    with tempfile.TemporaryDirectory(dir=work) as td:
        image=Path(td)/'offline.fat'
        # A generic FAT allocator can split a file and break the firmware
        # contiguous-chain reader. Preserve all existing directory entries.
        buf=bytearray(fat)
        start=(32+1032)*512
        cursor=start+5*1024
        buf[cursor:]=bytes(len(fat)-cursor)
        for at in (16384,280576):
            buf[at+7*4:at+516*512]=bytes(516*512-7*4)
        for name,(pos,old_size,_) in sorted(paths.items(),key=lambda pair:pair[1][0]):
            blob=files[name]
            cluster=(pos-start)//1024+2
            indices=[i for i in range(start,start+5*1024,32)
                if buf[i] not in (0,46,229) and not buf[i+11]&24 and
                   struct.unpack_from('<H',buf,i+26)[0]+(struct.unpack_from('<H',buf,i+20)[0]<<16)==cluster
                   and u(buf,i+28)==old_size]
            assert len(indices)==1,indices
            off=indices[0]
            c=(cursor-start)//1024+2
            n=(len(blob)+1023)//1024
            assert c+n<=66026
            struct.pack_into('<H',buf,off+20,c>>16)
            struct.pack_into('<HI',buf,off+26,c&65535,len(blob))
            for at in (16384,280576):
                for idx in range(c,c+n):
                    struct.pack_into('<I',buf,at+idx*4,idx+1 if idx<c+n-1 else 0xfffffff)
            buf[cursor:cursor+len(blob)]=blob
            cursor+=1024*n
        for fs in (512,7*512):
            if buf[fs:fs+4]==b'RRaA':
                struct.pack_into('<II',buf,fs+488,(len(buf)-cursor)//1024,2+(cursor-start)//1024)
        image.write_bytes(buf)
        final=image.read_bytes()
        second,available,reserve=audit(final)
        assert reserve==margin-changed and set(second)=={sha(raw) for raw in files.values()}
        assert len(final)==len(fat) and reserve>0
        for path,raw in files.items():
            assert subprocess.check_output(['mtype','-i',image,'::/'+path])==raw
        # This is an expansion-size trial, NOT a bootable image. The historical
        # firmware's expected CRC is stale and must be separately rebound.
        pc=h+fd+bytes(0x301000-len(h)-len(fd))+final
        assert len(pc)==0x4400000
        wire=gzip.compress(pc,compresslevel=9,mtime=0)+dtb
        candidate=8192+((len(wire)+4095)&~4095)
        decoder=zlib.decompressobj(31)
        assert decoder.decompress(wire)==pc and decoder.unused_data==dtb and decoder.eof
        assert candidate <= 64<<20
        sentry=dict(capacity=len(final),expanded=len(pc),kernel_delta=changed,
            image_estimate_bytes=candidate,remaining_clusters=available,guard_remaining=reserve,
            fat_sha256=sha(final),fat_crc32=crc(final),kernel_digest=sha(data),
            kernel_crc=crc(data),all_files_verified=True,unchanged_non_kernel=len(files)-1,
            expected_crc_rebound=False,fit_only=True,deployment_permitted=False,hardware='NOT_RUN')
        return sentry
if __name__=='__main__':
    if not __debug__: raise SystemExit('assertions required')
    print(json.dumps(rehearsal(*map(Path,sys.argv[1:])),indent=2))
