"""COM3 transport adapter. Caller owns the opened bounded stream and sinks.
No device discovery, no hardware access on import, no automatic retry.
"""
from pathlib import Path
import struct, hashlib, json, time, runpy
from peer import Peer,S,U,IDS
here=Path(__file__).resolve().parent
old=here/'serve-houji-cache.py'
assert hashlib.sha256(old.read_bytes()).hexdigest()=='9e31602ada9fa9551a43da63345a1d18458d1a22c9423b569ec47a4a01de699d'
v1=runpy.run_path(str(old))
PIN_D='6ea5075f841579fc551813cbab39cb1360c29f3167b40d9e0939a078761f672c'
PIN_R='fddc3708adbe278eb7dfc247d96508f5e26cf6a759b5017c78e334cbe1ee18ec'
KEYS='phase device registration_errno resource_verified dyld_grants resource_grants dyld_read resource_read waited queue_full timeout bad_response vfs first_pid1_launchd_ms first_md3_ro_ms sample_ms'.split()
Q="requests peak waits wait_us pressure rejected timeouts completed failed queued dequeued grants queue_full depth bytes errno first_read_ms".split()
KEYS+=["md2_vfs","map0","map1","map2","mismatch"]+[v+"_"+k for v in ("md2","md3") for k in Q]
assert len(KEYS)==55 and len(Q)==17
def readn(stream,n,end):
    data=bytearray()
    while len(data)<n:
        if time.monotonic()>=end:raise TimeoutError('partial %d of %d'%(len(data),n))
        piece=stream.read(n-len(data))
        if piece is None or len(piece)>n-len(data):raise IOError('receive count')
        data.extend(piece)
    return bytes(data)

def serve(files,pins,stream,end,events,status,io):
    peer=Peer(files,pins)
    records=0
    def event(kind,**kw):
        events.write(json.dumps(dict(event=kind,time_ns=time.monotonic_ns(),**kw))+'\n')
    try:
        hello=readn(stream,20,end)
        v1['write_all'](stream,peer.accept(hello),end)
        event('hello_replied')
        while time.monotonic()<end:
            first=readn(stream,1,min(end,time.monotonic()+5) if peer.ack else end)
            packet=first+readn(stream,87,min(end,time.monotonic()+3))
            if packet[:4] in (b'HDQ3',b'HRQ3'):
                if not peer.ack or records>=24:raise ValueError('unexpected telemetry')
                extra=readn(stream,220,min(end,time.monotonic()+3))
                packet=packet[:2]+b'A'+packet[3:]
            else:extra=None
            reply=peer.accept(packet)
            magic,s,i,h,o,n,code=S.unpack(packet)
            if extra:
                records+=1
                stats=dict(zip(KEYS,struct.unpack('<55I',extra)))
                if stats['map2']>>20:raise ValueError('invalid file mask')
                stats['files_matched']=sum(stats['map'+str(k)].bit_count() for k in range(3))
                event('ack_stats',role=magic[1:2].decode(),seq=i,**stats)
            if magic[:2]==b'HD':
                for key,trace in [('trace_io_frame',io),('trace_status_frame',status)]:
                    v1[key](trace,'request' if reply else 'verified_ack',i,o,n)
            elif i<=32 and not reply:
                event('resource_ack',index=o//U,seq=i)
            if reply and len(reply)==88:event('source_error',role=magic[1:2].decode(),seq=i)
            if reply:v1['write_all'](stream,reply,min(end,time.monotonic()+4))
        if peer.ack:raise TimeoutError('missing final ACK')
    except Exception as ex:
        event('link_closed',error=str(ex),pending=peer.ack is not None)
        raise
    finally:peer.close()

def open_inputs(stack,project,history):
    # Do not read any volumes specified by the peer.
    a=json.loads((project/'outputs/resource-a1-host.json').read_text())
    if a['state']!='PASS' or a['volume']['sha256']!=IDS[1].hex():raise ValueError('A1 manifest')
    v1['open_manifest'].__globals__['MANIFEST']=history/'work/ufs-cache-full-hfsx-runtime/cache-chunks.json'
    pins=[v1['open_manifest'](),list(map(bytes.fromhex,a['volume']['chunks']))]
    if hashlib.sha256(b''.join(pins[0])).hexdigest()!=PIN_D or hashlib.sha256(b''.join(pins[1])).hexdigest()!=PIN_R:
        raise ValueError('chunk table')
    paths=[history/'outputs/houji-23g90-arm64e-dyld-cache-full.hfsx',project/'outputs/resource-a1-preferences.hfsx']
    return [stack.enter_context(p.open('rb')) for p in paths],pins
