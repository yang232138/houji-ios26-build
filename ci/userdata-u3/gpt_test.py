"""Offline protocol corruption tests. The stock identity path stays private."""
from pathlib import Path
import sys
import zlib
import struct
from gpt_archive import B,N,digest,receive,layout,parse,plan,stock,manifest


def run(raw):
    if not __debug__:raise RuntimeError('enable assertions')
    good,proof,stats=receive(raw,0x2468)
    assert good[:4096].count(0)>4087 and stats['pieces_per_round']==224
    rows=raw.splitlines()
    def reject(fn,*a):
        try:fn(*a)
        except ValueError:return
        raise AssertionError("corruption accepted")
    index=next(i for i,row in enumerate(rows)if b' piece 'in row)
    pos=rows[index].index(b' hex=')+5
    frame=bytearray(rows[index])
    frame[pos]=ord('f')
    body=frame.rpartition(b' *')[0]
    revised=body+b' *%08x'%zlib.crc32(body)
    for replacement in ([],[rows[index],rows[index]],[frame],[revised],[rows[index+1]]):
        reject(receive,b'\n'.join(rows[:index]+replacement+rows[index+1:]),0x2468)
    reject(receive,b'\n'.join(rows[:index+224]),0x2468)
    reject(receive,raw,0x2469)
    before=bytearray(8192)
    for i,label,lo,hi in ((33,'userdata',layout.A,layout.Z),(34,'super_ext',layout.Z+1,N-6)):
        before[(i-1)*128:i*128]=layout.encode(label,lo,hi,i)
    pair=layout.pair(before)
    m=bytearray(B)
    m[450]=238
    m[510:512]=bytes.fromhex('55aa')
    struct.pack_into('<II',m,454,1,N-1)
    original=b''.join([m,pair[1],pair[2],pair[N-5],pair[N-1]])
    ref={'primary':digest(pair[1]),'backup':digest(pair[N-1]),'both-tables':digest(before),'repeat':digest(pair[1])}
    stock(original,ref)
    for offset in (450,B+8,2*B+7,4*B+15,6*B+50):
        corrupted=bytearray(original)
        corrupted[offset]^=1
        reject(parse,corrupted)
    reject(stock,original,dict(ref,primary='0'*64,repeat='0'*64))
    projected,p=plan(original,ref)
    assert p['entries'][34]==parse(original)[0]['entries'][34]
    assert p['entries'][33]['last']<p['entries'][35]['first']
    assert manifest(original,ref,'probe')['pins'] is None
    assert not manifest(projected,ref,'plan')['enabled']
    reject(manifest,original,ref,'deploy')
    reject(manifest,projected,ref,'probe')
    return dict(status='PASS',scope='host-only fixtures',chunk_negative=7,metadata_negative=6,
                manifest_negative=2,frames=stats['frames'],complete_pages=7)
if __name__=='__main__':
    import json
    print(json.dumps(run(Path(sys.argv[1]).read_bytes())))
