"""Only exercise the new bounded A32 telemetry extension in memory."""
from bridge import *
from contextlib import ExitStack
from io import StringIO
root=here.parents[2]
history=Path('D:/Codex/2026-12-14/xiaomi-14-houji-soc-snapdragon-8')
class Link:
    def __init__(self,case):
        self.data=b'HYR3'+bytes(range(16))
        self.case=case
        self.n=0
    def write(self,b):
        b=bytes(b)
        if b[:4]==b'HYS3':
            self.s=b[4:]
            self.request()
        else:
            assert b[:4]==b'HDS3' and len(b)==U+88
            self.n+=1
            base=[5,3,0,32,self.n,1,0,0,0,0,0,0,1,0,0,1234]
            maps=[2,0xffffffff,0xffffffff,0xfffff,0]
            md2=[0]*17
            md3=[0]*17
            md3[8]=17  # Q_FAILED
            extra=base+maps+md2+md3
            assert len(extra)==55
            self.data=b'HDQ3'+b[4:88]+struct.pack('<55I',*extra)
            if self.case=='bad':self.data=self.data[:36]+bytes(4)+self.data[40:]
            if self.case=='partial':self.data=self.data[:-1]
            if self.case=='limit' and self.n<25:self.request()
        return len(b)
    def request(self):
        self.data+=S.pack(b'HDR3',self.s,self.n+1,IDS[0],20000*U,U,0)
    def read(self,n):
        if not self.data:raise EOFError('end')
        k=min(7,n)
        b=self.data[:k]
        self.data=self.data[k:]
        return b
with ExitStack() as stack:
    fs,pins=open_inputs(stack,root,history)
    for case,k in [('good',1),('partial',0),('bad',0),('limit',24)]:
        e,status,io=StringIO(),StringIO(),StringIO()
        try:serve(fs,pins,Link(case),time.monotonic()+10,e,status,io)
        except (EOFError,ValueError) as ex:err=str(ex)
        else:raise AssertionError
        events=[json.loads(l) for l in e.getvalue().splitlines()]
        assert len([v for v in events if v['event']=='ack_stats'])==k
        assert len([l for l in status.getvalue().splitlines() if 'verified_ack' in l])==k
        assert not io.getvalue()
        if k:assert events[1]['device']==3 and events[1]['sample_ms']==1234 and events[1]['files_matched']==84 and events[1]['md3_failed']==17
        assert err=={'good':'end','bad':'ack','partial':'end','limit':'unexpected telemetry'}[case]
        print(case,'validated status pairs',k,'terminal',err)
