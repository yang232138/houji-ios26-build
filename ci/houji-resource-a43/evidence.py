"""Summarize the single A4.3 RAM-only run, including the recovered lsd events."""
from pathlib import Path
import json, statistics, hashlib, runpy, contextlib, io as iomod, sys

root = Path(__file__).resolve().parents[2]
base = root / 'outputs/resource-a43'
def load(p): return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def rows(p): return [json.loads(x) for x in Path(p).read_text(encoding='utf-8-sig').splitlines()]
tl = rows(base/'timeline.jsonl'); ev = rows(base/'events.jsonl')
io_rows = rows(base/'io.jsonl'); st_rows = rows(base/'status.jsonl')
gate = load(base/'gate.json')
assert tl[0]['stage']=='armed' and tl[-1]['stage']=='android_recovered'
assert sum(x['stage']=='boot_result' for x in tl)==1
t0 = next(x['time_ns'] for x in tl if x['stage']=='boot_result')
def sec(ns): return round((ns-t0)/1e9,4)

# Complete host-side ACK accounting (ordinary + status reads).
byid={}
for src,x in [('io',x) for x in io_rows]+[('status',x) for x in st_rows]:
    byid.setdefault(x['request'],[]).append((src,x))
bad=[]; paired=[]
for k,v in sorted(byid.items()):
    if len(v)!=2 or v[0][1]['event']!='request' or v[1][1]['event']!='verified_ack':
        bad.append(k); continue
    a,b=v[0][1],v[1][1]
    assert a['length']==b['length']==262144
    if 'offset' in a: assert a['offset']==b['offset']
    if 'chunk' in a: assert a['chunk']==b['chunk']
    paired.append((a,b))
assert not bad and sorted(byid)==list(range(1,len(byid)+1)), bad[:5]
lat=sorted((b['time_ns']-a['time_ns'])/1e6 for a,b in paired)
ra=[x for x in ev if x['event']=='resource_ack']
assert len(ra)==32 and [x['seq'] for x in ra]==list(range(1,33))
assert [x['index'] for x in ra]==list(range(32))

stats=[x for x in ev if x['event']=='ack_stats']
assert len(stats)==19
for x in stats:
    assert x['md2_grants']==x['dyld_grants'] and x['md3_grants']==x['resource_grants']
    assert x['md3_requests']-x['md3_grants']==x['md3_rejected']+x['md3_depth']
    assert x['md2_requests']-x['md2_grants']==x['md2_rejected']+x['md2_depth']
    assert x['md2_queued']-x['md2_dequeued']==x['md2_depth']
    assert x['md3_queued']-x['md3_dequeued']==x['md3_depth']
    assert x['md2_waits']+x['md3_waits']==x['waited']
    assert x['md2_queue_full']+x['md3_queue_full']==x['queue_full']
last=stats[-1]
assert last['phase']==5 and last['device']==3 and last['registration_errno']==0 and last['resource_verified']==32
assert last['vfs']==2 and last['first_md3_ro_ms']==63216 and last['md2_vfs']==2
assert last['md2_requests']==last['md2_queued']==last['md2_dequeued']==last['md2_grants']==5475
assert last['md2_completed']==5474 and last['md2_failed']==0 and last['md2_peak']==5
assert last['md2_waits']==2662 and last['md2_wait_us']==161594399 and last['md2_bytes']==228564726
assert last['md3_requests']==last['md3_queued']==last['md3_dequeued']==last['md3_grants']==last['md3_completed']==44
assert last['resource_read']==11 and last['md3_bytes']==8423424 and last['md3_waits']==1
assert last['md3_wait_us']==33680 and last['md3_first_read_ms']==62574
assert last['queue_full']==last['timeout']==last['bad_response']==0
assert last['md2_rejected']==last['md3_rejected']==last['md2_timeouts']==last['md3_timeouts']==0
assert last['map0']==last['map1']==0xffffffff and last['map2']==0xfffff and last['mismatch']==0
assert last['files_matched']==84

# Decode the existing status-block text format. Chunks >20001 are ordinary
# md2 reads interleaved in the status trace, not frame bytes.
req={}
for x in st_rows:
    if x['event']=='request': req[x['request']]=(x['chunk'],x['time_ns'],None)
    else:
        c,s,_=req[x['request']]; req[x['request']]=(c,s,x['time_ns'])
pairs=[(i,*v) for i,v in sorted(req.items()) if v[0]<=20001]
frames=[]; active=None; high=None; errors=[]
for ri,c,s,e in pairs:
    if c==20000:
        if active is not None: errors.append('interrupted'); frames.append(active)
        active={'start_time_ns':s,'request':ri,'text':''}; high=None
    elif active is None:
        errors.append('orphan %s'%ri)
    elif c==20001 and high is None:
        active['end_time_ns']=e; frames.append(active); active=None
    elif 19968<=c<19984 and high is None:
        high=(c-19968)<<4
    elif 19984<=c<20000 and high is not None:
        ch=high+c-19984
        if 32<=ch<127: active['text']+=chr(ch)
        else: errors.append('badchar %d'%ch)
        high=None
    else:
        errors.append('invalid %s %s'%(ri,c)); high=None
if active is not None: errors.append('unterminated')
assert errors==['unterminated'],errors
partial=active['text']; assert active is not None and partial.startswith('G1 ')
for f in frames:
    f['start_s']=sec(f['start_time_ns']); f['end_s']=sec(f['end_time_ns'])
partial_info={'request':active['request'],'start_s':sec(active['start_time_ns']),
              'text':partial,'reason':'trial-end before closing chunk 20001'}

# Parse the historical S0/W/D frames and the new A4.3 L/E/C/G records.
with contextlib.redirect_stdout(iomod.StringIO()):
    oldmod=runpy.run_path(str(root/'work/analyze-lsd1.py'))
oldframes=[f for f in frames if f['text'].startswith(('F0 ','X1 ','D1 ','D2 ','B0 ','Q5 ','S0 ','W1 ','W2 ','W3 ','MOUNT PASS'))]
old=oldmod['parse']([f['text'] for f in oldframes])
L1=[f['text'] for f in frames if f['text'].startswith('L1 ')][0]
L0=[f['text'] for f in frames if f['text'].startswith('L0 ')][0]
L2=[f['text'] for f in frames if f['text'].startswith('L2 ')][0]
L3=[f['text'] for f in frames if f['text'].startswith('L3 ')][0]
G0=[f['text'] for f in frames if f['text'].startswith('G0 ')][0]
assert not any(f['text'].startswith('G1 ') for f in frames)
events=[f['text'] for f in frames if f['text'].startswith(('E1 ','C1 '))]
assert len(events)==8 and sum(x.startswith('E1 ') for x in events)==3 and sum(x.startswith('C1 ') for x in events)==5

def ints(s): return [int(x) for x in s.split(',')[1:]]
def numeric_after_prefix(s): return [int(x) for x in s.split(' ',1)[1].split(',')]
l1_vals=numeric_after_prefix(L1); l0_vals=ints(L0); l3_vals=ints(L3)
assert len(l1_vals)==8 and len(l0_vals)==14 and len(l3_vals)==11
L1d=dict(begin_ms=l1_vals[0],end_ms=l1_vals[1],polls=l1_vals[2],queue_errors=l1_vals[3],
         event_count=l1_vals[4],dropped=l1_vals[5],log_available=l1_vals[6],manifest_failure=l1_vals[7])
L0d=dict(first_pid=l0_vals[0],last_pid=l0_vals[1],seen=l0_vals[2],changes=l0_vals[3],exits=l0_vals[4],
         query_errors=l0_vals[5],first_exit_pid=l0_vals[6],last_exit_pid=l0_vals[7],
         watch_failures=l0_vals[8],watch_error=l0_vals[9],first_event_flags=l0_vals[10],
         first_event_data=l0_vals[11],event_flags=l0_vals[12],event_data=l0_vals[13])
L2s=ints(L2); assert len(L2s)==8 and L2s[0]==1
L2d=dict(valid=True,pid=L2s[1],ppid=L2s[2],bsd_status=L2s[3],uid=L2s[4],gid=L2s[5],ruid=L2s[6],rgid=L2s[7])
L3d=dict(current_pid=l3_vals[0],initial_watch=l3_vals[1],late_watch=l3_vals[2],watch_error=l3_vals[3],
         lookup_errors=l3_vals[4],launchd_mentions=l3_vals[5],seen_polls=l3_vals[6],
         late_changes=l3_vals[7],late_exits=l3_vals[8],first_seen_ms=l3_vals[9],last_seen_ms=l3_vals[10])
life=[]
for text in events:
    kind=text[:2]; body=text[3:].split(',')
    assert body[0]=='l'
    rec=dict(kind=kind,service=body[0],previous_ms=int(body[1]),ms=int(body[2]),pid=int(body[3]))
    if kind=='E1':
        rec['flags']=int(body[4],16); rec['data']=int(body[5],16)
        ws=rec['data']&0xffff
        if ws&0x7f and (ws&0x7f)!=0x7f:
            rec['decoded']={'kind':'signal','signal':ws&0x7f,'name':'SIGABRT' if (ws&0x7f)==6 else None,
                            'core_dump':bool(ws&0x80),'exit_status':None}
        elif (ws&0x7f)==0:
            rec['decoded']={'kind':'exit','exit_status':(ws>>8)&0xff,'signal':None,'core_dump':None}
        else:
            rec['decoded']={'kind':'stopped','signal':ws&0x7f}
        assert rec['flags']==0x86000000 and rec['data']==6 and rec['decoded']['name']=='SIGABRT'
    else:
        rec['next_pid']=int(body[4]); rec['bsd_error']=int(body[5]); rec['parent']=int(body[6])
        rec['status']=int(body[7]); rec['path_result']=int(body[8])
    life.append(rec)
assert [x['pid'] for x in life if x['kind']=='E1']==[14,21,25]
assert [x['next_pid'] for x in life if x['kind']=='C1' and x['next_pid']>0]==[21,25]
assert L2d['pid']==14 and L2d['ppid']==1 and L2d['uid']==501 and L2d['gid']==501
assert L0d['first_pid']==14 and L0d['last_pid']==14 and L0d['watch_failures']==0
assert L3d['late_changes']==5 and L3d['late_exits']==3 and L3d['current_pid']==0
assert L3d['first_seen_ms']==153800 and L3d['last_seen_ms']==168329
assert L1d['event_count']==8 and L1d['dropped']==0 and L1d['log_available']==1 and L1d['manifest_failure']==0
g0=numeric_after_prefix(G0); assert len(g0)==3; assert g0==[104108,41,1]
report=dict(
  host_time_after_fastboot={x['stage']:sec(x['time_ns']) for x in tl},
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
  last_snapshot=last,status_snapshots=stats,
  frames=frames,frame_decode_errors=errors,partial_frame=partial_info,
  old_observer=old,lifecycle_header=L1d,lsd_early=L0d,lsd_bsd=L2d,lsd_late=L3d,
  lsd_events=life,log_summary=dict(bytes=g0[0],matched_lines=g0[1],shown=g0[2]),
  lsd_log_first_line_partial=partial[len('G1 '):],
)
(base/'analysis.json').write_text(json.dumps(report,indent=2)+'\n')
(base/'all-frames.json').write_text(json.dumps({'frames':frames,'partial':partial_info,'errors':errors},indent=2)+'\n')
print('A43_ANALYSIS_WRITTEN',base/'analysis.json')
print(json.dumps({k:report[k] for k in ['ack_pairs','transactions_io','transactions_status','ack_latency_host_ms','stats_snapshots','last_sample_ms','lsd_early','lsd_bsd','lsd_late','lsd_events','lsd_log_first_line_partial']},indent=2))
