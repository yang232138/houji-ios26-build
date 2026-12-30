"""Only an anonymous sparse test file. No device input, output or flashing."""
import struct
import uuid
import zlib
import binascii
import hashlib
import io
from pathlib import Path

B=4096
N=61952000
A=2260480
Z=61427706
SIZE=1<<24
START=((Z+1)//256)*256-SIZE
END=START+SIZE-1
DISK=uuid.UUID(int=456).bytes_le
GUID=uuid.UUID(int=457).bytes_le
LINUX=uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le

def encode(name,lo,hi,n):
    return struct.pack('<16s16sQQQ72s',LINUX,uuid.UUID(int=n).bytes_le,lo,hi,0,name.encode('utf-16le'))

def pair(table):
    def header(lba,peer,entries):
        buf=bytearray(B)
        struct.pack_into("<8sIIII4Q16sQIII",buf,0,b'EFI PART',65536,92,0,0,
                         lba,peer,6,N-6,DISK,entries,64,128,zlib.crc32(table))
        struct.pack_into("<I",buf,16,zlib.crc32(buf[:92]))
        return bytes(buf)
    return {1:header(1,N-1,2),2:table,N-5:table,N-1:header(N-1,1,N-5)}

def decode(f):
    def fetch(at,n):
        f.seek(at*B)
        block=f.read(n*B)
        if len(block)!=n*B:
            raise ValueError("short")
        return block
    def verify(at,peer,table):
        h=bytearray(fetch(at,1))
        signature,revision,length,crc,reserved,here,other,first,last,disk,loc,count,width,arr=struct.unpack_from("<8sIIIIQQQQ16sQIII",h)
        if (signature,revision,length,reserved,here,other,first,last,disk,loc,count,width)!=(
                b'EFI PART',65536,92,0,at,peer,6,N-6,DISK,table,64,128):
            raise ValueError('geometry')
        h[16:20]=bytes(4)
        blob=fetch(table,2)
        if binascii.crc32(h[:92])!=crc or binascii.crc32(blob)!=arr:
            raise ValueError('CRC')
        return blob
    a=verify(1,N-1,2)
    if a!=verify(N-1,1,N-5):
        raise ValueError('peer')
    rows={}
    ids=set()
    for i in range(64):
        e=a[i*128:i*128+128]
        if not any(e):continue
        typ,uid,lo,hi,flags,name=struct.unpack('<16s16sQQQ72s',e)
        label=name.decode('utf-16le').rstrip(chr(0))
        if not label or chr(0) in label or label in rows or uid in ids or not any(uid) or not any(typ):
            raise ValueError('identity')
        if not 6<=lo<=hi<=N-6 or any(lo<=r[1] and hi>=r[0] for r in rows.values()):
            raise ValueError("overlap")
        ids.add(uid)
        rows[label]=(lo,hi,i+1)
    return rows

def exercise():
    if not __debug__:
        raise RuntimeError("run with assertions")
    before=bytearray(8192)
    # Opaque synthetic stand-in for the protected prefix and 31 earlier partitions.
    for i in range(32):
        lo=6 if i==0 else i*256
        hi=A-1 if i==31 else (i+1)*256-1
        before[i*128:(i+1)*128]=encode('mock%d'%i,lo,hi,i+1)
    before[4096:4224]=encode('userdata',A,Z,33)
    before[4224:4352]=encode('super_ext',Z+1,N-6,34)
    after=bytearray(before)
    struct.pack_into('<Q',after,4096+40,START-1)
    after[4352:4480]=encode('unixnu',START,END,457)
    assert before[:4136]==after[:4136] and before[4144:4352]==after[4144:4352]
    assert before[4480:]==after[4480:] and START%256==0 and END<=Z
    old,new=pair(before),pair(after)
    class Sparse(io.BytesIO):
        def seek(self, offset, whence=0):
            if whence or offset%B or offset//B not in old:
                raise ValueError("outside metadata")
            page=offset//B
            slot=page if page<=2 else (4 if page==N-5 else 6)
            return super().seek(slot*B)
    with Sparse() as f:
        def apply(sectors):
            for i,data in sectors.items():
                f.seek(i*B)
                f.write(data)
            f.flush()
        def bad(sectors):
            apply(sectors)
            try:decode(f)
            except ValueError:return
            raise AssertionError('unsafe GPT accepted')
        apply(old)
        orig=decode(f)
        assert orig['userdata']==(A,Z,33)
        bad({N-5:after})
        apply(new)
        proposed=decode(f)
        assert proposed['unixnu']==(START,END,35)
        assert proposed['userdata']==(A,START-1,33)
        assert all(proposed[k]==v for k,v in orig.items() if k!='userdata')
        bad({N-1:bytes(B)})
        bad({**new,1:old[1],2:before})
        for row in (encode('unixnu',START-1,END,457),encode('unixnu',START,Z+1,457),encode('userdata',START,END,457),encode('unixnu',START,END,33)):
            invalid=bytearray(after)
            invalid[4352:4480]=row
            bad(pair(invalid))
        apply(old)
        assert decode(f)==orig
        for lba,b in old.items():
            f.seek(lba*B)
            assert f.read(len(b))==b
        return dict(evidence="synthetic only",before=orig,after=proposed,crc=True,rollback=True,
                    independent_parser="struct + binascii",negative_cases=7,device_changes=0)
if __name__=="__main__":
    print(exercise()['after']['unixnu'])
