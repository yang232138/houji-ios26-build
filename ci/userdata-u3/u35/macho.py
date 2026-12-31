"""Read-only Mach-O audit: file offsets, protection, symbols and code pages."""
import json, struct, sys, hashlib, zlib
from pathlib import Path

def require(condition, what):
    if not condition:
        raise ValueError(what)

def check(path, kind, entry):
    blob=path.read_bytes()
    u=lambda p:struct.unpack_from('<I',blob,p)[0]
    q=lambda p:struct.unpack_from('<Q',blob,p)[0]
    magic,cpu,sub,typ,n,size,flags,_=struct.unpack_from('<8I',blob)
    require((magic,cpu,sub&0xffffff,typ)==(0xfeedfacf,0x100000c,2,2),'not an arm64e executable')
    i=32
    commands=[]
    segments=[]
    libs=[]
    dylinker=None
    pc=None
    pages=0
    platform=None
    undefined=None
    for _ in range(n):
        tag,sz=u(i),u(i+4)
        require(sz>=8 and not sz%8 and i+sz<=32+size<=len(blob),'command bounds')
        commands.append(tag)
        def pathref():
            pos=u(i+8)
            require(12<=pos<sz and b'\0' in blob[i+pos:i+sz],'path command')
            return blob[i+pos:i+sz].split(b'\0')[0].decode()
        if tag==0x19:
            name=blob[i+8:i+24].rstrip(b'\0').decode()
            addr,extent,off,total,_,prot=struct.unpack_from('<4Q2I',blob,i+24)
            require(total<=extent and off+total<=len(blob) and (prot&6)!=6,'bounds/WX')
            segments.append(dict(segment=name,address=addr,file_offset=off,filesize=total,protection=prot))
        elif tag==0x32:
            platform=[u(i+8),u(i+12),u(i+16)]
        elif tag==5:
            require(u(i+8)==6 and u(i+12)==68 and sz>=288,'ARM_THREAD_STATE64')
            pc=q(i+16+32*8)
        elif tag==0x80000028:
            pc=q(i+8)
        elif tag==14:
            dylinker=pathref()
        elif tag in (12,24,31,35,0x80000018,0x8000001f,0x80000023):
            libs.append(pathref())
        elif tag==0xb:
            undefined=u(i+28)
        elif tag==0x1d:
            start,length=u(i+8),u(i+12)
            sig=blob[start:start+length]
            get=lambda p:struct.unpack_from('>I',sig,p)[0]
            require(len(sig)==length and get(0)==0xfade0cc0,'embedded signature')
            for index in range(get(8)):
                if get(12+index*8)!=0:
                    continue
                pos=get(16+index*8)
                require(get(pos)==0xfade0c02 and get(pos+12)&2,'ad hoc CodeDirectory')
                hp=get(pos+16)
                pages=get(pos+28)
                require(get(pos+32)==start and sig[pos+36:pos+38]==b'\x20\x02','coverage or hash type')
                stride=1<<sig[pos+39]
                require(4096<=stride<=16384 and pages==(start+stride-1)//stride,'signature page count')
                for k in range(pages):
                    digest=hashlib.sha256(blob[k*stride:min(start,(k+1)*stride)]).digest()
                    require(digest==sig[pos+hp+k*32:pos+hp+k*32+32],'signed page hash')
        i+=sz
    require(i==32+size and commands.count(0x1d)==1 and pages>0,'header/signature')
    require(platform and platform[0]==2 and platform[1]>>16==26,'iOS deployment target')
    require(any(seg['protection']&4 and seg['address']<=entry<seg['address']+seg['filesize']
                for seg in segments),'entry outside signed text')
    if kind=='static':
        require(not (flags&4) and not libs and not dylinker and not undefined and
                commands.count(5)==1 and 0x80000028 not in commands and pc==entry,'static command set')
    else:
        require((flags & 0x200004)==0x200004 and commands.count(0x80000028)==1 and 5 not in commands and
                dylinker=='/usr/lib/dyld' and libs==['/usr/lib/libSystem.B.dylib'],'dynamic command set')
        require(pc+next(m['address'] for m in segments if m['segment']=='__TEXT')==entry,'LC_MAIN != _main')
    return dict(kind=kind,cpu='arm64e',raw_subtype=hex(sub),flags=hex(flags),platform=platform,entry=hex(entry),
                loader=dylinker,dependencies=libs,thread=5 in commands,main=0x80000028 in commands,
                signed_pages_verified=pages,undefined_entries=undefined,segments=segments,
                sha256=hashlib.sha256(blob).hexdigest(),crc32='%08x'%zlib.crc32(blob),bytes=len(blob),
                hardware='NOT_RUN',installation_permitted=False)
if __name__=='__main__':
    binary,kind,entry=sys.argv[1:]
    print(json.dumps(check(Path(binary),kind,int(entry,16)),indent=2))
