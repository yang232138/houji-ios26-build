"""Symbolicate A4.4 userabort return addresses with the verified 23G90 cache."""
from pathlib import Path
import struct,json,uuid,bisect,runpy

P=Path(__file__).resolve().parents[2]; out=P/'outputs'
src=(P/'work/symbolicate-faultdiag.py').read_text()
ns={'__file__':str(P/'work/symbolicate-faultdiag.py')}
exec('\n'.join(src.splitlines()[:31]),ns)
files=ns['files']; part=ns['part']
maps=[]
for name in files:
    if name.endswith('.symbols'): continue
    h=part(name,0,512)
    if not h.startswith(b'dyld_v1  arm64e'): continue
    pos,cnt=struct.unpack_from('<II',h,16)
    for a,n,off,mp,ip in struct.iter_unpack('<3Q2I',part(name,pos,32*cnt)):
        maps.append((a,a+n,name,off,ip))
def loc(addr,n=1):
    hits=[(name,off+addr-a,ip) for a,b,name,off,ip in maps if a<=addr<addr+n<=b]
    if len(hits)!=1: raise ValueError(('loc',hex(addr),hits[:3]))
    return hits[0]
def vm(addr,n):
    name,o,_=loc(addr,n); return part(name,o,n)
ranges,cache_id=runpy.run_path(str(P/'work/analyze-faultdiag.py'))['cache_index']()

frames=json.loads((out/'resource-a44/all-frames.json').read_text())['frames']
addr_tokens=[]
for f in frames:
    if f['text'].startswith('U2 l,'):
        addr_tokens += f['text'].split(',')[2:]
slide=0x15c28000
assert len(addr_tokens)==11

def uleb(buf,i):
    v=0
    for k in range(10):
        b=buf[i]; i+=1; v|=(b&127)<<(7*k)
        if b<128: return v,i
    raise ValueError('invalid uleb')

modules={}
def module_for(uns):
    owners=[r for r in ranges if r[0]<=uns<r[1]]
    assert len(owners)==1,(hex(uns),owners[:4])
    base,end,path,uid=owners[0]
    if base in modules: return modules[base]
    head=vm(base,32); magic,cpu,sub,ft,cmds,nb=struct.unpack_from('<6I',head,0)
    assert magic==0xfeedfacf and cpu==0x100000c and nb<0x20000
    data=vm(base+32,nb); lc={}; seg={}; pos=0; actual_uuid=None; symtab=None; fstart=None
    for _ in range(cmds):
        typ,size=struct.unpack_from('<II',data,pos); cmd=data[pos:pos+size]
        if typ==0x19:
            sn=cmd[8:24].split(b'\0')[0].decode(); seg[sn]=struct.unpack_from('<4Q',cmd,24)
        elif typ==0x1b:
            actual_uuid=str(uuid.UUID(bytes=cmd[8:24]))
        elif typ==0x2:
            symtab=struct.unpack_from('<4I',cmd,8)
        elif typ==0x26:
            fstart=struct.unpack_from('<II',cmd,8)
        else: lc[typ]=cmd
        pos+=size
    assert pos==nb and actual_uuid==uid,(path,actual_uuid,uid)
    link=seg['__LINKEDIT']
    def linkread(off,n):
        assert link[2]<=off<off+n<=link[2]+link[3],(off,n,link)
        return vm(link[0]+off-link[2],n)
    syms=[]
    if symtab:
        symoff,nsyms,stroff,strsize=symtab
        if nsyms:
            for strx,typ,sn,desc,va in struct.iter_unpack('<IBBHQ',linkread(symoff,nsyms*16)):
                if va==0: continue
                nm=linkread(stroff+strx,min(300,strsize-strx)).split(b'\0')[0].decode(errors='replace')
                syms.append((va,nm,typ,sn))
            syms.sort()
    starts=[]
    if fstart:
        try:
            blobs=linkread(*fstart); a=base; i=0
            while i<len(blobs):
                d,i=uleb(blobs,i)
                if not d: break
                a+=d; starts.append(a)
        except AssertionError:
            starts=[]
    modules[base]=dict(base=base,end=end,path=path,uuid=uid,linkread=linkread,
                       syms=syms,starts=starts,seg=seg,lc=lc)
    return modules[base]

results=[]
for i,t in enumerate(addr_tokens):
    raw=int(t,16); canonical=raw & 0xfffffffff
    if canonical==0:
        results.append(dict(index=i,raw=t,canonical='0x0',status='invalid/zero after PAC mask')); continue
    unslid=(canonical-slide)&0xfffffffff
    mod=module_for(unslid); syms=mod['syms']; starts=mod['starts']
    x=bisect.bisect_right(starts,unslid)-1
    function_start=starts[x] if x>=0 else None
    function_end=starts[x+1] if x>=0 and x+1<len(starts) else None
    fsyms=[(hex(va),nm) for va,nm,typ,sn in syms if function_start is not None and function_start<=va<function_end]
    k=bisect.bisect_right(syms,(unslid,chr(0x10ffff),0xff,0xffff))-1
    nearest=dict(va=hex(syms[k][0]),name=syms[k][1],offset=hex(unslid-syms[k][0])) if k>=0 else None
    results.append(dict(index=i,raw=t,canonical=hex(canonical),unslid=hex(unslid),slide=hex(slide),
        module=mod['path'],module_base=hex(mod['base']),module_offset=hex(unslid-mod['base']),
        uuid=mod['uuid'],function_start=hex(function_start) if function_start else None,
        function_end=hex(function_end) if function_end else None,
        offset_in_function=hex(unslid-function_start) if function_start else None,
        function_symbols=fsyms,nearest_symbol=nearest))
report=dict(addresses=results,slide=hex(slide),mask='0xfffffffff',
    mask_note='Raw userabort addresses carry high arm64e pointer-auth/tag bits. Low 36 bits followed by subtracting the recorded slide yield executable ranges in the verified 23G90 cache for 10/11 values; the remaining value becomes zero (end of FP walk). This mask is an empirical canonical-address recovery, not a claimed PAC key recovery. No debugger key or signed pointer modification was used.',
    source=cache_id, frames_raw=addr_tokens)
(out/'resource-a44/abort-symbols.json').write_text(json.dumps(report,indent=2)+'\n')
for r in results:
    print(r['index'],r.get('module',''),r.get('module_offset',''),r.get('function_symbols'),r.get('nearest_symbol'))
