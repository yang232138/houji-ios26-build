"""Recover a truncated mirror only if every historical and new on-device digest matches."""
import struct
import zlib
import re
from gpt_archive import B,N,digest,require,stock

def recover(raw,nonce,ref):
    require(0<len(raw)<=262144 and __debug__ and raw.endswith(b'\n'),"stream incomplete")
    rows=[row for row in raw.splitlines() if row]
    frames=[]
    for i,line in enumerate(rows):
        body,sep,crc=line.rpartition(b' *')
        require(sep and re.fullmatch(b'[0-9a-f]{8}',crc) and len(line)<384 and int(crc,16)==zlib.crc32(body),"CDC framing")
        prefix=b'U2 %08x %d '%(nonce,i)
        require(body.startswith(prefix),"unknown sequence or nonce")
        frames.append(body[len(prefix):])
    require(len(rows)>28 and frames[26]==b'end status=pass',"probe not finished")
    pins={}
    for msg in frames[:27]:
        if msg.startswith(b'hash '):
            data=re.fullmatch(rb'hash region=([a-z-]+) bytes=(4096|8192) sha256=([a-f0-9]{64})',msg)
            require(data is not None and data[1] not in pins,'probe hash framing')
            pins[data[1]]=data[3]
    require(len(pins)==4 and {k.decode():v.decode() for k,v in pins.items()}==ref,'current GPT probe vs prior')
    header=re.fullmatch(rb'gpt311 round=0 blocks=7 bytes=28672 pieces=224 sha256=([0-9a-f]{64})',frames[27])
    require(header,"missing on-device digest")
    body=bytearray()
    for i,msg in enumerate(frames[28:]):
        piece=re.fullmatch(rb'piece round=0 index=([0-9]{1,3}) hex=([0-9a-f]{256})',msg)
        require(piece and int(piece[1])==i,"gap or duplicate in prefix")
        body+=bytes.fromhex(piece[2].decode())
    require(6*B+92<=len(body)<=7*B,"missing GPT fields")
    main=bytes(body[B:2*B])
    table=bytes(body[B*2:B*4])
    require(digest(main)==ref['primary']==ref['repeat'] and digest(table)==ref['both-tables'],"historical pin")
    require(body[4*B:6*B]==table,"received secondary table disagrees")
    peer=body[6*B:]
    require(struct.unpack_from("<I",peer,12)[0]==92,"unknown backup header length")
    checked=bytearray(peer[:92])
    checksum=struct.unpack_from("<I",checked,16)[0]
    struct.pack_into("<I",checked,16,0)
    require(zlib.crc32(checked)==checksum,"received backup CRC")
    require(not any(peer[92:]),"nonzero reserved area")
    rebuilt=bytes(body)+bytes(7*B-len(body))
    require(digest(rebuilt[6*B:])==ref['backup'],"backup pin")
    require(len(rebuilt)==7*B and digest(rebuilt)==header[1].decode(),"kernel SHA256")
    stock(rebuilt,ref)
    return rebuilt,b'\n'.join(rows[:27])+b'\n',dict(frames=len(rows),prefix_bytes=len(body),received_pieces=len(frames)-28,
        missing_pieces=224-len(frames)+28,restored_bytes=len(rebuilt)-len(body),rounds_received=0,
        prefix_matches=True,live_manifest_sha256_match=True,prior_header_array_peer_match=True,raw_bytes=len(raw),
        frame_crc_errors=0,complete_raw_replay=False,sha256=digest(rebuilt))
