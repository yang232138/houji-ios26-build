"""Read-only HFSX gate and regular-file-only K80 overlay simulator."""
from pathlib import Path
import hashlib
import os
import struct
import tempfile
import zlib

PAGE=4096
PAGES=1<<20
META=33
SIZE=(PAGES+META)*PAGE

def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()

def exact(f,n):
    buf=f.read(n)
    if len(buf)!=n:
        raise ValueError("short page")
    return buf

def geometry(path,gib):
    if not path.is_file() or path.stat().st_size != gib<<30:
        raise ValueError("size")
    with path.open("rb") as f:
        def at(pos,n):
            f.seek(pos)
            return exact(f,n)
        head=at(1024,512)
        peer=at((gib<<30)-1024,512)
        assert head[:4]==peer[:4]==b'HX\0\5' and head[40:48]==peer[40:48]
        assert head[112:]==peer[112:]
        flags=int.from_bytes(head[4:8],'big')
        assert flags&0x8100==256
        block,num,free=struct.unpack_from(">III",head,40)
        assert block==PAGE and num*PAGE==gib<<30
        trees={}
        for offset,name in enumerate(("allocation","extents","catalog","attributes","startup")):
            pos=112+80*offset
            size=struct.unpack_from(">Q",head,pos)[0]
            if not size:
                assert name in ("startup","attributes")
                continue
            start,count=struct.unpack_from(">II",head,pos+16)
            assert start+count<=num and size<=count*PAGE
            if name=="allocation":
                bits=at(start*PAGE,size)
                assert len(bits)*8==num and sum(b.bit_count() for b in bits)==num-free
            elif name!="startup":
                node=at(start*PAGE,64)
                depth,root,leaves,first,last,width=struct.unpack_from(">HIIIIH",node,14)
                assert node[8]==1 and width>=512 and width&(width-1)==0 and size%width==0
                assert all(i<size//width for i in (root,first,last))
                if root:
                    assert at(start*PAGE+root*width+8,1) in (b'\xff',b'\0')
                trees[name]=dict(depth=depth,records=leaves,width=width)
        assert bits[0]&128 and bits[-1]&1
        return dict(signature="HFSX",bytes=num*PAGE,free_blocks=free,trees=trees,
                    journaled=bool(flags&0x2000),bitmap=True,
                    primary=hashlib.sha256(head).hexdigest(),alternate=hashlib.sha256(peer).hexdigest(),
                    header_diffs=sum(a!=b for a,b in zip(head,peer)),metadata_forks_equal=True)

class Overlay:
    """Offline SHNGDATA v1. No raw devices. Only newly created temp files."""
    def __init__(self,seed,digest,folder):
        self.seed=seed
        self.digest=digest
        self.path=folder/'store'
        if not seed.is_file() or seed.stat().st_size!=PAGES*PAGE:
            raise ValueError("seed size")
        header=struct.pack("<8sIIQ32sI",b"SHNGDATA",1,64,PAGES,bytes.fromhex(digest),1)
        self.header=header+struct.pack("<I",zlib.crc32(header))+bytes(PAGE-64)
        with self.path.open('xb') as f:
            f.write(self.header+bytes(32*PAGE))
            f.truncate(SIZE)

    def check(self,f):
        if os.fstat(f.fileno()).st_size!=SIZE:
            raise ValueError("length")
        f.seek(0)
        if exact(f,PAGE)!=self.header:
            raise ValueError("header, CRC or seed identity")
        return exact(f,32*PAGE)

    def read(self,i):
        if not 0<=i<PAGES:
            raise IndexError
        with self.path.open("rb") as f:
            bits=self.check(f)
            if bits[i//8]&(1<<(i%8)):
                f.seek((META+i)*PAGE)
                return exact(f,PAGE)
            with self.seed.open("rb") as sf:
                sf.seek(i*PAGE)
                return exact(sf,PAGE)

    def simulate(self,i,b,interrupt=False):
        if not 0<=i<PAGES or len(b)!=PAGE:
            raise ValueError("outside window")
        with self.path.open("r+b") as f:
            bits=self.check(f)
            f.seek((META+i)*PAGE)
            f.write(b)
            f.flush()
            os.fsync(f.fileno())
            if not interrupt:
                f.seek(PAGE+i//8)
                f.write(bytes([bits[i//8]|(1<<(i%8))]))
                f.flush()
                os.fsync(f.fileno())

def offline(seed,sha,seed_target):
    if not __debug__ or not seed.is_file() or digest(seed)!=sha:
        raise ValueError("seed hash")
    import subprocess,sys,shutil
    with tempfile.TemporaryDirectory() as name:
        folder=Path(name)
        target=folder/"copy"
        shutil.copyfile(seed,target)
        assert digest(target)==sha
        store=Overlay(target,sha,folder)
        index=PAGES-3
        pristine=store.read(index)
        v=bytes(x^123 for x in pristine)
        store.simulate(index,v,True)
        assert store.read(index)==pristine
        store.simulate(index,v)
        code="""from pathlib import Path
import sys
from volumes import *
obj=Overlay.__new__(Overlay)
obj.path=Path(sys.argv[1])
obj.seed=obj.path.parent/"copy"
obj.header=bytes.fromhex(sys.argv[2])
obj.digest=sys.argv[3]
assert obj.read(PAGES-3)==bytes.fromhex(sys.argv[4])
assert obj.read(0)==obj.seed.open('rb').read(PAGE)
"""
        subprocess.run([sys.executable,'-B','-c',code,str(store.path.resolve()),store.header.hex(),sha,v.hex()],
                       cwd=Path(__file__).resolve().parent,check=True)
        trusted=hashlib.sha256(store.header+exact_meta(store)).digest()
        store.simulate(index,pristine,True)
        assert store.read(index)==pristine and store.read(index)!=v
        for i in (-1,PAGES):
            try: store.read(i)
            except IndexError: pass
            else: raise AssertionError("bounds")
        with store.path.open('r+b') as f:
            f.seek(PAGE+127)
            f.write(b'\1')
        assert hashlib.sha256(store.header+exact_meta(store)).digest()!=trusted
        with store.path.open('r+b') as f:
            f.seek(57)
            f.write(b'\x80')
        try: store.read(index)
        except ValueError: pass
        else: raise AssertionError("header")
        with store.path.open('r+b') as f:
            f.write(store.header+bytes(32*PAGE))
        assert not any(exact_meta(store)) and store.read(index)==pristine
        assert store.read(PAGES-1)==read_last(seed)
        if not seed_target.exists():
            with seed_target.open('xb') as f:
                f.write(store.header+bytes(32*PAGE))
        assert seed_target.read_bytes()==store.header+bytes(32*PAGE)
        return dict(offline=True,seed_copy=True,header_crc=True,reopen_other_process=True,
                    interrupted_new_page_hidden=True,interrupted_existing_page_unprotected=True,
                    bad_header_rejected=True,bitmap_external_snapshot_required=True,
                    bounds=True,logical_reset=True,metadata_bytes=33*PAGE,device_writes=0)

def exact_meta(obj):
    with obj.path.open("rb") as f:
        return obj.check(f)

def read_last(path):
    with path.open("rb") as f:
        f.seek(-PAGE,2)
        return exact(f,PAGE)
