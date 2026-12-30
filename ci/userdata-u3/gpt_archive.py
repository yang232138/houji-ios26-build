"""Strict U3.1.1 reader. Offline paths only, no phone interface."""
from pathlib import Path
from hashlib import sha256
import binascii
import json
import uuid
import zlib
import struct
import re
import io
import copy
import layout

B=layout.B
N=layout.N
label="unixnu"
assert B==1<<12
def require(test,reason):
    if not test:
        raise ValueError(reason)

def digest(data):
    return sha256(data).hexdigest()


def receive(raw,nonce):
    require(0<len(raw)<=262144 and 0<nonce<2**32,"capture limit")
    headers={}
    pages={}
    endings=set()
    old=[]
    seen=set()
    ordered=[]
    for line in raw.splitlines():
        if not line: continue
        body,sep,crc=line.rpartition(b' *')
        require(len(line)<384 and sep and re.fullmatch(b'[a-f0-9]{8}',crc)
                and int(crc,16)==zlib.crc32(body),"CDC CRC or framing")
        marker,token,serial,msg=body.split(b' ',3)
        require(marker==b'U2' and token==b'%08x'%nonce and re.fullmatch(b'[0-9]{1,4}',serial),"foreign session")
        number=int(serial)
        require(number not in seen,"duplicate serial")
        seen.add(number)
        ordered.append(number)
        if msg.startswith(b'gpt311 '):
            m=re.fullmatch(rb'gpt311 round=([01]) blocks=7 bytes=28672 pieces=224 sha256=([a-f0-9]{64})',msg)
            require(m and int(m[1]) not in headers,"invalid manifest")
            index=int(m[1])
            headers[index]=m[2].decode()
            pages[index]={}
        elif msg.startswith(b'piece '):
            m=re.fullmatch(rb'piece round=([01]) index=([0-9]{1,3}) hex=([a-f0-9]{256})',msg)
            require(m,"malformed payload")
            idx,n=int(m[1]),int(m[2])
            require(idx in pages and idx not in endings and n==len(pages[idx]) and n<224,"block missing or duplicate")
            pages[idx][n]=bytes.fromhex(m[3].decode())
        elif msg.startswith(b'sealed '):
            m=re.fullmatch(rb'sealed round=([01]) pieces=224',msg)
            require(m and int(m[1]) in pages and int(m[1]) not in endings,"bad seal")
            endings.add(int(m[1]))
        elif not headers:old.append(line)
        else:require(msg.startswith((b'power ',b'wake ',b'io ',b'end ')),"unknown trailer")
    require(ordered==list(range(len(ordered))),"serial gap")
    require(len(old)==27 and b' end status=pass ' in old[-1],"probe incomplete")
    require(endings==set(headers)=={0,1},"two declarations and seals required")
    copies=[]
    for i in range(2):
        require(len(pages[i])==224,"missing piece")
        image=b''.join(pages[i].values())
        require(len(image)==28672 and digest(image)==headers[i],"raw length or sha256")
        copies.append(image)
    require(copies[0]==copies[1],"replay differs")
    return copies[0],b'\n'.join(old)+b'\n',dict(frames=len(ordered),bytes=len(raw),raw_bytes=len(image),
        rounds=2,pieces_per_round=224,duplicates=0,replay_equal=True,crc_errors=0,sha256=digest(image))


def parse(snapshot):
    if len(snapshot)!=7*B:raise ValueError("seven pages")
    mbr=snapshot[:B]
    parts=[mbr[446+i*16:462+i*16] for i in range(4)]
    protect=[p for p in parts if p[4]==238]
    require(mbr[510:512]==bytes.fromhex('55aa') and len(protect)==1 and not protect[0][0],"PMBR")
    require(struct.unpack_from('<II',protect[0],8)==(1,N-1)and
            all(not any(p) for p in parts if p!=protect[0]),"hybrid or short MBR")
    def header(at,peer,pos,offset,items):
        raw=snapshot[offset:offset+B]
        tag,rev,sz,crc,res,self_lba,alternate,lo,hi,disk,array,n,w,array_crc=struct.unpack_from('<8s4I4Q16sQ3I',raw)
        require((tag,rev,sz,res,self_lba,alternate,lo,hi,array,n,w)==(
              b'EFI PART',65536,92,0,at,peer,6,N-6,pos,64,128),"geometry")
        require(any(disk)and zlib.crc32(raw[:16]+bytes(4)+raw[20:92])==crc,"header CRC")
        e=snapshot[items:items+8192]
        require(zlib.crc32(e)==array_crc,"array CRC")
        slots={}
        unique=set()
        holes=[]
        names=set()
        for i in range(n):
            start=i*w
            row=e[start:start+w]
            typ,guid,first,last,attrs,chars=struct.unpack('<16s16sQQQ72s',row)
            if not any(typ):
                require(not any(row),"inactive slot contains metadata")
                holes.append(i+1)
                continue
            name=chars.decode('utf-16le').rstrip(chr(0))
            require(name and chr(0) not in name and name.casefold() not in names,"name")
            require(any(guid) and guid not in unique and guid!=disk and lo<=first<=last<=hi,"identity or bounds")
            names.add(name.casefold())
            unique.add(guid)
            slots[i+1]=dict(slot=i+1,name=name,first=first,last=last,attrs=attrs,
              type=str(uuid.UUID(bytes_le=typ)),guid=str(uuid.UUID(bytes_le=guid)))
        cursor=lo
        free=[]
        for slot in sorted(slots.values(),key=lambda e:e['first']):
            require(slot['first']>=cursor,"overlap")
            if slot['first']>cursor:free.append([cursor,slot['first']-1])
            cursor=slot['last']+1
        if cursor<=hi:free.append([cursor,hi])
        return dict(header_crc=f'{crc:08x}',entries_crc=f'{array_crc:08x}',lba=at,array=pos,
           disk=str(uuid.UUID(bytes_le=disk)),usable=[lo,hi],vacant=holes,entries=slots,unallocated=free)
    primary=header(1,N-1,2,B,2*B)
    backup=header(N-1,1,N-5,6*B,4*B)
    require(snapshot[2*B:4*B]==snapshot[4*B:6*B],"raw entry bytes")
    for k in ('disk','usable','entries','vacant','unallocated','entries_crc'):
        require(primary[k]==backup[k],"GPT peer "+k)
    return primary,backup


def stock(raw,reference):
    h,b=parse(raw)
    for region,block in [('primary',raw[B:2*B]),('both-tables',raw[2*B:4*B]),('backup',raw[6*B:])]:
        require(digest(block)==reference[region],"U2.3 pin "+region)
    require(reference['repeat']==reference['primary'],"prior repeat")
    user=h['entries'][33]
    require(user['name']=='userdata' and user['first']==layout.A and user['last']==layout.Z,"userdata")
    extra=h['entries'][34]
    require(extra['name']=='super_ext' and extra['first']==layout.Z+1 and extra['last']==N-6,"protected tail")
    require(all(e['name']!=label for e in h['entries'].values()),"already allocated")
    return h,b


def plan(raw,reference):
    # Private in-memory revision. No callable disk backend.
    before,_=stock(raw,reference)
    available=[slot for slot in before['vacant'] if slot>34]
    require(available,"no safe empty row")
    slot=available[0]
    first=layout.START
    last=layout.END
    require(first%256==0 and first>layout.A and last<=layout.Z,"alignment")
    require(first-layout.A>0 and last-first+1==1<<24,"budget")
    new=bytearray(raw)
    for pos,arr in ((B,2*B),(6*B,4*B)):
        struct.pack_into('<Q',new,arr+32*128+40,first-1)
        start=arr+(slot-1)*128
        require(not any(raw[start:start+128]),"slot")
        # Tag the simulated partition as a placeholder in the host manifest.
        new[start:start+128]=layout.encode(label,first,last,457)
        struct.pack_into('<I',new,pos+88,binascii.crc32(new[arr:arr+8192]))
        struct.pack_into('<I',new,pos+16,0)
        struct.pack_into('<I',new,pos+16,binascii.crc32(new[pos:pos+92]))
    planned=bytes(new)
    after,peer=parse(planned)
    require(after['entries'][slot]['name']==label and after['entries'][slot]['first']==first and
            after['entries'][slot]['last']==last,"new partition")
    require(after['entries'][33]==dict(before['entries'][33],last=first-1),"userdata identity")
    for off in (2*B,4*B):
        for i in range(64):
            p=off+128*i
            if i==slot-1:continue
            lo,hi=(40,48) if i==32 else (128,128)
            require(raw[p:p+lo]==planned[p:p+lo]and raw[p+hi:p+128]==planned[p+hi:p+128],"protected entry")
    changes={i for i,(x,y)in enumerate(zip(raw,planned)) if x!=y}
    for pos,arr in ((B,2*B),(6*B,4*B)):
        for i,n in ((pos+16,4),(pos+88,4),(arr+32*128+40,8),(arr+(slot-1)*128,128)):
            changes.difference_update(range(i,i+n))
    require(not changes,"reserved bytes changed")
    return planned,after


def manifest(raw,ref,mode):
    if mode=="plan":
        p,mirror=parse(raw)
        slot=p['entries']
        require(any(x['name']==label for x in slot.values()),"missing plan")
        return dict(kind="simulation",deployable=False,enabled=False,pins=None)
    stock(raw,ref)
    require(mode=="probe","a deployed identity requires approved post-install evidence")
    return dict(kind="observed-stock",deployable=False,enabled=False,pins=None)
