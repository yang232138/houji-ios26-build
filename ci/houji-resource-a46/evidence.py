"""A4.6 evidence summary from the single RAM-only run."""
from pathlib import Path
import json,re,hashlib,statistics,runpy,io,contextlib,bisect,zlib

P=Path(__file__).resolve().parents[2]; D=P/'outputs/resource-a46'; W=P/'work/a46'
def load(p): return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def rows(p): return [json.loads(x) for x in Path(p).read_text(encoding='utf-8-sig').splitlines()]
tl=rows(D/'timeline.jsonl'); ev=rows(D/'events.jsonl'); ior=rows(D/'io.jsonl'); st=rows(D/'status.jsonl')
frames=load(D/'all-frames.json')['frames']; texts=[f['text'] for f in frames]
assert len(frames)==20 and all(f['complete'] for f in frames)
assert frames[-1]['text']=='W! limit'
t0=next(x['time_ns'] for x in tl if x['stage']=='boot_result')
def sec(ns): return round((ns-t0)/1e9,3)
timeline={x['stage']:sec(x['time_ns']) for x in tl}
assert tl[0]['stage']=='armed' and tl[-1]['stage']=='android_recovered' and tl[-1]['boot_completed']==1
pre=load(W/'preflight.json'); gate=load(D/'gate.json'); hfs=load(W/'hfs.json'); rv=load(W/'root-verification.json'); pp=load(W/'post-publish.json')
assert pre['result']=='PASS' and gate['result']=='PASS' and rv['status']=='PASS' and pp['status']=='PASS'
assert pre['image_sha256']=='258d44fcd81f4af9cf12d78ff8c7fe827461bd938322d5a40b11c909bf648476'
assert pre['image_bytes']==52744192

# Requests: all complete for A4.6.
by={}
for x in ior+st: by.setdefault(x['request'],[]).append(x)
assert sorted(by)==list(range(1,5947)) and all(len(v)==2 for v in by.values())
lat=sorted((v[1]['time_ns']-v[0]['time_ns'])/1e6 for v in by.values())
stats=[x for x in ev if x['event']=='ack_stats']; last=stats[-1]
assert len(stats)==20 and last['sample_ms']==313613 and last['vfs']==2 and last['md3_requests']==44
assert last['files_matched']==84 and last['mismatch']==0 and last['md2_failed']==0 and last['md2_timeouts']==0
assert last['md2_vfs']==2 and last['resource_verified']==32 and last['md3_bytes']==8423424
assert last['bad_response']==0 and last['queue_full']==0 and last['md2_queue_full']==0

def frame(prefix): return next(t for t in texts if t.startswith(prefix))
def body(tag):
    s=frame(tag+' ')
    return int(s.split()[1])
v0=frame('V0 ')
e0,l0=v0.split(' ',1)[1].split(';'); e0=[int(x) for x in e0.split(',')]; l0=[int(x) for x in l0.split(',')]
assert e0==[50486,0,0,0,0,1] and l0==[110069,16,0,16,0,1]
c0=frame('C0 ')
m=re.fullmatch(r'C0 E:l(\d+)/(\d+)/(\d+):u(\d+)/(\d+)/(\d+);L:l(\d+)/(\d+)/(\d+):u(\d+)/(\d+)/(\d+)',c0)
assert m, c0
cl=[int(x) for x in m.groups()]
# E lsd detail/saved/str, E um ..., L lsd ..., L um ...
assert cl==[0,0,0,0,0,0,70,56,0,0,0,0],cl

# K records carry an explicit total/offset; reconstruct and check against C0.
kmap={}
for t in texts:
    mm=re.fullmatch(r'K([EL])([lu])([dxr]) (\d+),(\d+) (.*)',t,flags=re.S)
    if mm:
        key=(mm.group(1),mm.group(2),mm.group(3)); total=int(mm.group(4)); off=int(mm.group(5))
        assert key not in kmap or kmap[key][0]==total
        kmap.setdefault(key,{})[off]=mm.group(6)
        assert off+len(mm.group(6))<=total
assert set(kmap)=={('L','l','d'),('L','l','x')},kmap.keys()
recon={}
for key,parts in kmap.items():
    total=next(iter(kmap[key].values())) and None
    # Every header has the same total; a complete reconstruction has no gap.
    total=int(dict((k,v) for k,v in []) or 0) if False else None
    # Parse total from a representative original text.
    mt=next(t for t in texts if t.startswith('K'+''.join(key)+' '))
    total=int(mt.split()[1].split(',')[0]); buf=bytearray(total); have=[False]*total
    for off,part in parts.items():
        b=part.encode()
        assert off+len(b)<=total
        buf[off:off+len(b)]=b; have[off:off+len(b)]=[True]*len(b)
    assert all(have)
    recon[key]=buf.decode()
assert len(recon[('L','l','d')])==70 and len(recon[('L','l','x')])==56
assert 'userabort_detail: lsd[13]' in recon[('L','l','d')]
assert 'userabort_saved: lsd[13]' in recon[('L','l','x')]
assert ('L','l','r') not in kmap and ('E','l','r') not in kmap and ('L','u','d') not in kmap

# Stacks and symbolization.
v1=frame('V1L l,'); v2=frame('V2L l,')
a=v1.split(' ',1)[1].split(','); assert len(a)==4
svc,pid,slide,n= a[0],int(a[1]),int(a[2],16),int(a[3])
assert svc=='l' and pid==13 and slide==0x1c1e0000 and n==11
vals=[int(x,16) for x in v2.split(',')[2:]]; assert len(vals)==n==11 and vals[-1]==0
frames_valid=vals[:-1]
with contextlib.redirect_stdout(io.StringIO()):
    sym=runpy.run_path(str(P/'work/a44/symbolize_abort.py'))
def resolve(v):
    u=(v-slide)&0xfffffffff
    mod=sym['module_for'](u); sy=mod.get('syms') or []
    i=bisect.bisect_right(sy,(u,chr(0x10ffff),0xff,0xffff))-1
    nm,off=(sy[i][1],u-sy[i][0]) if i>=0 else (None,None)
    return {'raw':hex(v),'unslid':hex(u),'module':mod['path'],'module_offset':hex(u-mod['base']),
            'nearest_symbol':nm,'symbol_offset':hex(off) if off is not None else None}
stack=[resolve(v) for v in frames_valid]
assert stack[0]['unslid']=='0x18f0defcc' and stack[0]['nearest_symbol']=='_abort'
assert stack[1]['unslid']=='0x18178b390' and stack[8]['nearest_symbol']=='__LSServerMain'
prev=load(P/'outputs/resource-a44/abort-symbols.json')
prev_u=[x['unslid'] for x in prev['addresses'][:len(stack)]]
assert [x['unslid'] for x in stack]==prev_u

d=re.search(r'userabort_detail: lsd\[(\d+)\] pc=0x([0-9a-f]+) lr=0x([0-9a-f]+) sp=0x([0-9a-f]+)',recon[('L','l','d')])
assert d, recon[('L','l','d')]
dpid=int(d.group(1)); pc=int(d.group(2),16); lr=int(d.group(3),16); sp=int(d.group(4),16)
pc_r=resolve(pc); lr_r=resolve(lr)
assert pc_r['nearest_symbol']=='___pthread_kill' and pc_r['symbol_offset']=='0x8'
assert lr_r['nearest_symbol']=='_pthread_kill' and lr_r['symbol_offset']=='0x10c'
x=re.search(r'x20=0x([0-9a-f]+) x19=0x([0-9a-f]+)',recon[('L','l','x')]); assert x
x20,x19='0x'+x.group(1),'0x'+x.group(2)

# Old observer records.
with contextlib.redirect_stdout(io.StringIO()):
    oldmod=runpy.run_path(str(P/'work/analyze-lsd1.py')); old=oldmod['parse']([t for t in texts if t.startswith(('F0 ','X1 ','D1 ','D2 ','B0 ','Q5 ','S0 ','W1 ','W2 ','W3 ','MOUNT PASS'))])
assert old['S0']['u']=={'state':1,'pid':8,'ever':1,'first_ms':91176,'last_ms':230419,'span_ms':139243,'early_seen':9,'late_seen':66,'polls':66,'early_changes':0,'early_exits':0,'late_changes':0,'late_exits':0}
assert old['S0']['s']['state']==1 and old['S0']['s']['pid']==9 and old['S0']['s']['late_exits']==0
assert old['S0']['l']['state']==2 and old['S0']['l']['first_ms']==172217 and old['S0']['l']['last_ms']==221815 and old['S0']['l']['late_exits']==8
assert old['D1']==old['D2'] and all(old['D1'][k]==0 for k in ('opens','clients','surface_clients','attempts','creates','swaps','copies'))
q5=[int(x) for x in frame('Q5 ').split(' ',1)[1].split(',')]; assert q5[4:6]==[34,0]
r0={m.group(1):m.group(2) for t in texts if (m:=re.fullmatch(r'R0 (\w+) (.*)',t))}
assert r0['pk']=='r=0 sz=133 mode=600 uid=0 gid=0' and r0['uk']=='r=-1' and r0['ud']=='r=-1'
assert r0['kd']=='r=0 sz=102 mode=700 uid=0 gid=0'

lsd_query={
 'source':'A4.6 V1L/V2L and K L l d/x; first lsd userabort captured (pid13)',
 'slide':hex(slide),'pid':pid,'nframes_parsed':n,'valid_frames':len(stack),
 'detail':recon[('L','l','d')],'detail_parsed':{'pid':dpid,'pc':hex(pc),'lr':hex(lr),'sp':hex(sp)},
 'detail_modules':{'pc':pc_r,'lr':lr_r,'sp':{'raw':hex(sp),'note':'saved user SP; not a shared-cache code address'}},
 'saved':recon[('L','l','x')],'saved_x20':x20,'saved_x19':x19,
 'stack':stack,'stack_matches_a44_exactly':True,
 'userabort_str':None,'userabort_str_present':False,'c0_lsd_str_length':0,
 'interpretation':[
   'The normalized stack is exactly the A4.4/A4.5 CoreServices container-query abort stack: _abort+0x94 -> CoreServices aborting function -> ... -> __LSServerMain+0x31c.' ,
   'The saved-state PC is ___pthread_kill+8 and LR is _pthread_kill+0x10c, consistent with the ordinary SIGABRT path after CoreServices abort.',
   'No userabort_str record was produced and no printable string was obtained; although saved x20 is a pointer, its pointed-to content is not available as a C string at the abort hook (consistent with free/lifetime before abort).',
   'The stack does not identify which of the query_create/get_single_result/get_path/sandbox-token failure branches led to this abort. Error domain/code/description remain undetermined.',
   'After loading the persona manifest, usermanagerd no longer aborts, but lsd still aborts through the same CoreServices stack. Manifest repair alone did not restore lsd.'
 ]}
(D/'lsd-query.json').write_text(json.dumps(lsd_query,indent=2)+'\n')

report={
 'image_sha256':pre['image_sha256'],'image_bytes':pre['image_bytes'],'kernel_sha256':load(W/'artifact/kernel-receipt.json')['kernel_sha256'],
 'kernel_commit':load(W/'artifact/kernel-receipt.json')['commit'],'kernel_run_id':load(W/'artifact/kernel-receipt.json')['run_id'],
 'helper':rv['helper'],'hfs':hfs,'timeline_s':timeline,'pre_boot_id_hash':tl[0]['pre_boot_id_hash'],'post_boot_id_hash':tl[-1]['post_boot_id_hash'],
 'ack':{'requests':len(by),'paired':len(by),'unpaired':[],'io_rows':len(ior),'status_rows':len(st),'resource_acks':32,'stats_snapshots':len(stats),
        'last_sample_ms':last['sample_ms'],'latency_ms':{'median':statistics.median(lat),'p95':lat[int(.95*len(lat))-1],'max':lat[-1]}},
 'last_snapshot':last,'files_matched':last['files_matched'],'md3_bytes':last['md3_bytes'],'md3_grants':last['md3_grants'],'resource_read':last['resource_read'],
 'frames':frames,'frame_count':len(frames),'frame_errors':[],
 'v0':{'early':{'log_bytes':e0[0],'lsd_lines':e0[1],'um_lines':e0[2],'abort_total':e0[3],'trap_lines':e0[4],'exception_log_seen':e0[5]},
       'late':{'log_bytes':l0[0],'lsd_lines':l0[1],'um_lines':l0[2],'abort_total':l0[3],'trap_lines':l0[4],'exception_log_seen':l0[5]}},
 'c0':{'raw':c0,'E_lsd':cl[0:3],'E_um':cl[3:6],'L_lsd':cl[6:9],'L_um':cl[9:12]},
 'k_records':{'keys':[''.join(k) for k in sorted(kmap)],'reconstructed':{''.join(k):v for k,v in recon.items()}},
 'lsd':lsd_query,'usermanagerd':{'present':True,'abort_lines_early':e0[2],'abort_lines_late':l0[2],'no_userabort':True,
    's0':old['S0']['u'],'last_sample_ms':last['sample_ms'],'usersession_kb_stat':r0['uk'],'usermanagement_dir_stat':r0['ud'],
    'did_not_abort':True,'session_setup_done_evidence':False,
    'interpretation':'The original userabort path is gone and PID8 stayed alive through the last poll (230419ms), but no positive USERMANAGERD SESSION SETUP DONE/usersession record was captured. This confirms removal of the original abort, not completion of session initialization.'},
 'r0':r0,'q5':q5,'observer':old,
 'missing_metrics':['W1/W2/W3 were not transmitted; after C0/K/V/R and S0 records the fd_report hit its 279000ms guard and emitted W! limit at 298.31s.'],
 'milestones':{
   'M0':'PASS','M1':'PASS','M2':'PASS','M3':'PASS (static path+ENOENT condition confirmed; no runtime error log required)',
   'M4':'PASS (manifest file present; original manifest-miss abort no longer occurs)',
   'M5':'PARTIAL (no SIGABRT, usermanagerd alive; session initialization completion not positively observed)',
   'M6':'NOT MET','M7':'NOT MET','M8':'NOT MET','M9':'NOT ACHIEVED','M10':'NO EVIDENCE (W missing)','M11':'NOT ACHIEVED','M12':'NOT ACHIEVED','M13':'NOT ACHIEVED','M14':'PASS'
 },
 'limitations':[
   'The 300s guest window ended before W1/W2/W3 could be sent; all critical records C0/V0/K/V/R/S0 were delivered complete. All 5946 requests were paired, no pending.',
   'No printable lsd userabort_str reached the host; container error domain/code/description remains unknown even though detail and the 10-frame stack match A4.4.',
   'No explicit session-setup success evidence for usermanagerd; usersession.kb and UserManagement directory were still absent at report time.',
   'No desktop/framebuffer progress: D1/D2 opens/clients/attempts/creates/swaps/copies all zero.'
 ]}
(D/'analysis.json').write_text(json.dumps(report,indent=2)+'\n')
um={'status':'no usermanagerd abort in A4.6','a46':report['usermanagerd'],'a45_baseline':load(P/'outputs/resource-a45/usermanagerd-stack.json'),'note':'A4.6 did not capture a new usermanagerd stack because its original abort path is gone.'}
(D/'usermanagerd-stack.json').write_text(json.dumps(um,indent=2)+'\n')
print('A46_EVIDENCE_WRITTEN',len(frames),'frames',len(kmap),'K records',len(stack),'lsd frames')
