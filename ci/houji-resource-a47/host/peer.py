"""A31 offline peer. External transport owns framing deadlines and close."""
import secrets, struct, hashlib, os, stat
U=262144
S=struct.Struct('<4s32sI32sQII')
IDS=tuple(bytes.fromhex(x) for x in (
'641ef64301efb09d49139fb04473c025263b5266d1ed4c4e4f7defb2830c272b',
'54dc58268de649d22f565fbe565621e63c5f19bd736e82a2cf83a5a6576de209'))
class Peer:
    def __init__(self,files,pins):
        for v,n in enumerate((20160,32)):
            info=os.fstat(files[v].fileno())
            if not stat.S_ISREG(info.st_mode) or files[v].writable() or info.st_size!=U*n or len(pins[v])!=n:
                raise ValueError('carrier')
        self.files,self.pins=files,pins
        self.sid=self.ack=None
        self.seq=[0,0]
        self.down=False
        self.error=[False,False]
    def close(self):
        self.down=True
        self.sid=self.ack=None
    def accept(self,b):
        try:return self._step(b)
        except Exception:
            self.close()
            raise
    def _step(self,b):
        if self.down:raise ValueError('closed')
        if not self.sid:
            if len(b)!=20 or b[:4]!=b'HYR3' or not any(b[4:]):raise ValueError('hello')
            self.sid=b[4:]+secrets.token_bytes(16)
            return b'HYS3'+self.sid
        if self.ack:
            if b!=self.ack:raise ValueError('ack')
            self.ack=None
            return b''
        magic,s,i,h,o,n,code=S.unpack(b)
        v=(b'HDR3',b'HRR3').index(magic)
        if self.error[v] or s!=self.sid or i!=self.seq[v]+1 or h!=IDS[v] or code or n!=U or o%U or o//U>=len(self.pins[v]):
            raise ValueError('request')
        self.seq[v]=i
        try:
            self.files[v].seek(o)
            data=self.files[v].read(n)
        except OSError:
            data=b''
        name=magic[:2]
        if len(data)!=U or hashlib.sha256(data).digest()!=self.pins[v][o//U]:
            self.error[v]=True
            return S.pack(name+b'S3',s,i,h,o,0,2)
        self.ack=S.pack(name+b'A3',s,i,h,o,U,0)
        return S.pack(name+b'S3',s,i,h,o,U,0)+data
