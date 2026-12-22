"""Summarize the single A4.4 run and its userabort return-address capture."""
from pathlib import Path
import json,statistics,runpy,contextlib,io as iomod

P=Path(__file__).resolve().parents[2]; D=P/'outputs/resource-a44'
def load(p): return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def rows(p): return [json.loads(x) for x in Path(p).read_text(encoding='utf-8-sig').splitlines()]
tl=rows(D/'timeline.jsonl'); ev=rows(D/'events.jsonl'); io_rows=rows(D/'io.jsonl'); st_rows=rows(D/'status.jsonl')
gate=load(D/'gate.json')
assert tl[0]['stage']=='armed' and tl[-1]['stage']=='android_recovered' and sum(x['stage']=='boot_result' for x in tl)==1
t0=next(x['time_ns'] for x in tl if x['stage']=='boot_result')
def sec(ns): return round((ns-t0)/1e9,4)

byid={}
for x in io_rows+st_rows: byid.setdefault(x['request'],[]).append(x)
assert sorted(byid)==list(range(1,len(byid)+1))
bad=[]; paired=[]
for k,v in sorted(byid.items()):
    if len(v)!=2 or v[0]['event']!='request' or v[1]['event']!='verified_ack': bad.append(k); continue
    assert v[0]['length']==v[1]['length']==262144
    if 'offset' in v[0]: assert v[0]['offset']==v[1]['offset']
    if 'chunk' in v[0]: assert v[0]['chunk']==v[1]['chunk']
    paired.append((v[0],v[1]))
assert not bad and len(paired)==5300 and len(io_rows)==7124 and len(st_rows)==3476
lat=sorted((b['time_ns']-a['time_ns'])/1e6 for a,b in paired)
ra=[x for x in ev if x['event']=='resource_ack']; assert len(ra)==32 and [x['seq'] for x in ra]==list(range(1,33))
stats=[x for x in ev if x['event']=='ack_stats']; assert len(stats)==18
last=stats[-1]; assert last['sample_ms']==278275
for x in stats:
    assert x['md2_grants']==x['dyld_grants'] and x['md3_grants']==x['resource_grants']
    assert x['md2_waits']+x['md3_waits']==x['waited']
    assert x['md2_queue_full']+x['md3_queue_full']==x['queue_full']
assert last['phase']==5 and last['device']==3 and last['registration_errno']==0 and last['resource_verified']==32
assert last['vfs']==2 and last['first_md3_ro_ms']==62182 and last['md3_first_read_ms']==61528 and last['md2_vfs']==2
assert last['md2_requests']==last['md2_queued']==last['md2_dequeued']==last['md2_grants']==4997
assert last['md2_completed']==4996 and last['md2_peak']==5 and last['md2_waits']==2643 and last['md2_wait_us']==162844013
assert last['md2_bytes']==222698778 and last['md2_failed']==0 and last['md2_rejected']==0
assert last['md3_requests']==last['md3_grants']==last['md3_completed']==44
assert last['resource_read']==11 and last['md3_bytes']==8423424 and last['md3_waits']==1
assert last['md3_wait_us']==31275 and last['md3_failed']==last['md3_rejected']==0
assert last['queue_full']==last['timeout']==last['bad_response']==0
assert last['mismatch']==0 and last['files_matched']==84
assert last['map0']==last['map1']==0xffffffff and last['map2']==0xfffff

# Decode status blocks using the historical framing rule.
req={}
for x in st_rows:
    if x['event']=='request': req[x['request']]=(x['chunk'],x['time_ns'],None)
    else:
        c,s,_=req[x['request']]; req[x['request']]=(c,s,x['time_ns'])
pairs=[(i,*v) for i,v in sorted(req.items()) if v[0]<=20001]
frames=[];active=None;high=None;errors=[]
for ri,c,s,e in pairs:
    if c==20000:
        if active is not None: errors.append('interrupted'); frames.append(active)
        active={'request':ri,'start_time_ns':s,'text':''}; high=None
    elif active is None: errors.append('orphan %s'%ri)
    elif c==20001 and high is None: active['end_time_ns']=e; frames.append(active); active=None
    elif 19968<=c<19984 and high is None: high=(c-19968)<<4
    elif 19984<=c<20000 and high is not None:
        ch=high+c-19984
        if 32<=ch<127: active['text']+=chr(ch)
        else: errors.append('badchar %d'%ch)
        high=None
    else: errors.append('invalid %s %s'%(ri,c)); high=None
if active is not None: errors.append('unterminated')
assert not errors and len(frames)==19
for f in frames: f['start_s']=sec(f['start_time_ns']); f['end_s']=sec(f['end_time_ns'])
oldframes=[f for f in frames if f['text'].startswith(('F0 ','X1 ','D1 ','D2 ','B0 ','Q5 ','S0 ','W1 ','W2 ','W3 ','MOUNT PASS'))]
with contextlib.redirect_stdout(iomod.StringIO()):
    oldmod=runpy.run_path(str(P/'work/analyze-lsd1.py')); old=oldmod['parse']([f['text'] for f in oldframes])
assert old['S0']['l']['ever']==1 and old['S0']['l']['late_changes']==13 and old['S0']['l']['late_exits']==7
assert old['S0']['s']['state']==1 and old['S0']['s']['pid']==9 and old['S0']['s']['late_exits']==0
assert old['W1']['SpringBoard']['waiting']==0 and old['W1']['SpringBoard']['uninterruptible']==1
assert old['W2']['SpringBoard']['waiting']==4 and old['W2']['SpringBoard']['uninterruptible']==0
assert old['W3']['SpringBoard']['waiting']==1 and old['W3']['SpringBoard']['uninterruptible']==1
assert old['D1']==old['D2']
assert all(old['D1'][k]==0 for k in ('opens','clients','surface_clients','attempts','creates','swaps','copies'))
q5=[f['text'] for f in frames if f['text'].startswith('Q5 ')][0]
q5v=[int(x) for x in q5.split(' ',1)[1].split(',')]
assert q5v==[151753,230301,84,0,12,11,0,2,0,2]   # count=12, dropped=11
u0=[f['text'] for f in frames if f['text'].startswith('U0 ')][0]
u0v=[int(x) for x in u0.split(' ',1)[1].split(',')]
assert u0v==[103958,16,0,16,0]
u1=[f['text'] for f in frames if f['text'].startswith('U1 ')]
u1l=[x for x in u1 if x.startswith('U1 l,')][0]; u1u=[x for x in u1 if x.startswith('U1 u,')][0]
vl=u1l.split(','); vu=u1u.split(',')
assert vl==['U1 l','14','15c28000','11'] and vu==['U1 u','0','0','0']
u2=[f['text'] for f in frames if f['text'].startswith('U2 ')]
addr_tokens=[]
for x in u2: addr_tokens += x.split(',')[2:]
assert len(addr_tokens)==11 and len(u2)==2
ws=[int(t,16) for t in addr_tokens]; canonical=[v&0xfffffffff for v in ws]; slide=0x15c28000
unslid=[(v-slide)&0xfffffffff for v in canonical]
assert sum(v!=0 for v in canonical)==10 and canonical[-1]==0
symbols=load(D/'abort-symbols.json')
assert len(symbols['addresses'])==11 and [x.get('canonical') for x in symbols['addresses']]==[hex(v) for v in canonical]
assert symbols['addresses'][0]['nearest_symbol']['name']=='_abort'
assert symbols['addresses'][8]['nearest_symbol']['name']=='__LSServerMain'
report=dict(host_time_after_fastboot={x['stage']:sec(x['time_ns']) for x in tl},
 pre_boot_id_hash=tl[0]['pre_boot_id_hash'],post_boot_id_hash=tl[-1]['post_boot_id_hash'],
 android_recovery_confirmed=tl[-1]['stage']=='android_recovered',
 image_sha256=gate['independent']['image_sha256'],kernel_sha256=gate['kernel'],
 ack_pairs=len(paired),transactions_io=len(io_rows)//2,transactions_status=len(st_rows)//2,
 resource_acks=len(ra),unique_requests=len(byid),max_request=max(byid),pending=0,bad=[],
 bytes_acknowledged=len(paired)*262144,
 ack_latency_host_ms=dict(median=round(statistics.median(lat),3),p95=round(lat[int(.95*len(lat))-1],3),max=round(lat[-1],3)),
 stats_snapshots=len(stats),first_sample_ms=stats[0]['sample_ms'],last_sample_ms=last['sample_ms'],
 first_phase5_sample=next(x['sample_ms'] for x in stats if x['phase']==5),
 first_md3_ro_seen_sample=next(x['sample_ms'] for x in stats if x['vfs']==2),
 last_snapshot=last,status_snapshots=stats,frames=frames,frame_decode_errors=errors,
 old_observer=old,q5=q5,q5_values=q5v,u0=u0,u0_values=u0v,u1_lsd=u1l,u1_usermanagerd=u1u,
 u2_lines=u2,raw_addresses=addr_tokens,pac_mask='0xfffffffff',slide=hex(slide),canonical_addresses=[hex(x) for x in canonical],
 valid_executable_addresses=sum(v!=0 for v in canonical),unresolved_zero_terminator=1,
 usermanagerd_userabort_lines=0,lsd_userabort_lines=16,
 lifecycle_overflow=dict(q5_count=12,q5_dropped=11,note='late-life buffer filled; S0 counters are larger (changes 13, exits 7)'),
 abort_symbols=symbols,
 limits=dict(usermanagerd_stack='not captured: U0 usermanagerd userabort count 0; U1 u,0,0,0',lsd_pc_lr_sp='not present in existing user_abort_trace output; only return-address chain is available',pac='high bits stripped by empirically validated low-36-bit mask; this is canonical address recovery, not key recovery'))
(D/'analysis.json').write_text(json.dumps(report,indent=2)+'\n')
print('A44_ANALYSIS_WRITTEN',D/'analysis.json')
print(json.dumps({k:report[k] for k in ['ack_pairs','transactions_io','transactions_status','ack_latency_host_ms','stats_snapshots','last_sample_ms','u0_values','u1_lsd','u1_usermanagerd','q5_values','valid_executable_addresses','lsd_userabort_lines','usermanagerd_userabort_lines']},indent=2))
