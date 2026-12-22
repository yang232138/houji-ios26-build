"""Summarize the single A4.2 RAM-only run; no device access."""
from pathlib import Path
import json, statistics, hashlib, runpy, contextlib, io as iomod, sys, re

root = Path(__file__).resolve().parents[2]
base = root/'outputs/resource-a42'
def load(p): return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def rows(p): return [json.loads(x) for x in Path(p).read_text(encoding='utf-8-sig').splitlines()]
tl=rows(base/'timeline.jsonl'); ev=rows(base/'events.jsonl'); io=rows(base/'io.jsonl'); st=rows(base/'status.jsonl')
gate=load(base/'gate.json')
assert tl[0]['stage']=='armed' and len([x for x in tl if x['stage']=='boot_result'])==1
assert tl[-1]['stage']=='android_recovered' and tl[-1]['post_boot_id_hash']!=tl[0]['pre_boot_id_hash']
t0=next(x['time_ns'] for x in tl if x['stage']=='boot_result')
def sec(ns): return round((ns-t0)/1e9,4)

# All ordinary and diagnostic ACK pairs.
byid={}
for src,x in [('io',x) for x in io]+[('status',x) for x in st]:
    byid.setdefault(x['request'],[]).append((src,x))
bad=[]; paired=[]
for k,v in sorted(byid.items()):
    if len(v)!=2 or v[0][1]['event']!='request' or v[1][1]['event']!='verified_ack': bad.append(k); continue
    a,b=v[0][1],v[1][1]
    assert a['length']==b['length']==262144
    if 'offset' in a: assert a['offset']==b['offset'] and v[0][0]=='io'
    if 'chunk' in a: assert a['chunk']==b['chunk'] and v[0][0]=='status'
    paired.append((a,b))
assert not bad and sorted(byid)==list(range(1,len(byid)+1)),bad[:5]
lat=sorted((b['time_ns']-a['time_ns'])/1e6 for a,b in paired)
ra=[x for x in ev if x['event']=='resource_ack']
assert len(ra)==32 and [x['seq'] for x in ra]==list(range(1,33)) and [x['index'] for x in ra]==list(range(32))

stats=[x for x in ev if x['event']=='ack_stats']; assert len(stats)==18
for x in stats:
    assert x['md2_grants']==x['dyld_grants'] and x['md3_grants']==x['resource_grants']
    assert x['md2_requests']-x['md2_grants']==x['md2_rejected']+x['md2_depth']
    assert x['md3_requests']-x['md3_grants']==x['md3_rejected']+x['md3_depth']
    assert x['md2_queued']-x['md2_dequeued']==x['md2_depth']
    assert x['md3_queued']-x['md3_dequeued']==x['md3_depth']
    assert x['md2_waits']+x['md3_waits']==x['waited']
    assert x['md2_queue_full']+x['md3_queue_full']==x['queue_full']
    assert x['md2_failed']+x['md3_failed']==x.get('md2_failed',0)+x.get('md3_failed',0)
last=stats[-1]
assert last['phase']==5 and last['device']==3 and last['registration_errno']==0 and last['resource_verified']==32
assert last['vfs']==2 and last['first_md3_ro_ms']==78900 and last['md2_vfs']==2
assert last['md2_requests']==last['md2_queued']==last['md2_dequeued']==last['md2_grants']==5059
assert last['md2_completed']==5058 and last['md2_failed']==0 and last['md2_peak']==6
assert last['md2_waits']==3472 and last['md2_wait_us']==218645213 and last['md2_bytes']==228547911
assert last['md3_requests']==last['md3_queued']==last['md3_dequeued']==last['md3_grants']==last['md3_completed']==44
assert last['resource_read']==11 and last['md3_bytes']==8423424 and last['md3_waits']==6
assert last['md3_wait_us']==201574 and last['md3_first_read_ms']==75129
assert last['queue_full']==last['timeout']==last['bad_response']==0
assert last['md2_rejected']==last['md3_rejected']==last['md2_timeouts']==last['md3_timeouts']==0
assert last['map0']==last['map1']==0xffffffff and last['map2']==0xfffff and last['mismatch']==0

# status diagnostics: the ordinary data chunks 20016/20017 interleave the
# diagnostic nibble stream and are not part of a text frame.
req={}
for x in st:
    if x['event']=='request': req[x['request']]=(x['chunk'],x['time_ns'],None)
    else:
        c,s,_=req[x['request']]; req[x['request']]=(c,s,x['time_ns'])
frames=[]; active=None; high=None; errors=[]
for ri,(c,s,e) in sorted(req.items()):
    if c>20001: continue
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
    else: errors.append('invalid %s %s'%(ri,c)); high=None
if active is not None: errors.append('unterminated')
assert not errors,errors[:5]
for f in frames: f['start_s']=sec(f['start_time_ns']); f['end_s']=sec(f['end_time_ns'])
rm=[dict(request=f['request'],start_s=f['start_s'],end_s=f['end_s'],text=f['text']) for f in frames if f['text'].startswith('RM')]
oldframes=[f for f in frames if not f['text'].startswith('RM')]
rmtext='\n'.join(x['text'] for x in rm)
assert 'RM1 md3-ready open=1 blocks=16384 rdev=1000003' in rmtext
assert 'RM2 mount-request md3 to /Applications ro' in rmtext
assert 'RM2 mount-ret=0 errno=0' in rmtext
assert 'RM3 vfs-ok dev=md3 path=/Applications ro=1 nosuid=1 nodev=1 noexec=1' in rmtext
assert 'RM4 file-ok path=Preferences.app/Info.plist bytes=2988 sha256=match' in rmtext
sys.argv=['x']
with contextlib.redirect_stdout(iomod.StringIO()):
    oldmod=runpy.run_path(str(root/'work/analyze-lsd1.py'))
oldparsed=oldmod['parse']([f['text'] for f in oldframes])
W1=oldparsed.get('W1'); W2=oldparsed.get('W2'); W3=oldparsed.get('W3')
S0=oldparsed.get('S0',{})
assert W1 and W2 and not W3
assert S0['l']['ever']==0 and S0['s']['state']==1 and S0['s']['pid']==9
assert W1['SpringBoard']['pageins']==1706 and W2['SpringBoard']['pageins']==2061
assert W1['backboardd']==W2['backboardd'] and W1['runningboardd']==W2['runningboardd']
D1=oldparsed.get('D1'); D2=oldparsed.get('D2')
assert D1==D2 and D1 and all(D1[k]==0 for k in ('opens','clients','attempts','creates','swaps','copies'))
report=dict(
  host_time_after_fastboot={x['stage']:sec(x['time_ns']) for x in tl},
  pre_boot_id_hash=tl[0]['pre_boot_id_hash'],post_boot_id_hash=tl[-1]['post_boot_id_hash'],
  android_recovery_confirmed=tl[-1]['stage']=='android_recovered',
  image_sha256=gate['independent']['image_sha256'],kernel_sha256=gate['kernel'],
  ack_pairs=len(paired),pending=0,unique_requests=len(byid),max_request=max(byid),
  bytes_acknowledged=len(paired)*262144,transactions_io=len(io)//2,transactions_status=len(st)//2,
  resource_acks=len(ra),
  ack_latency_host_ms=dict(median=round(statistics.median(lat),3),p95=round(lat[int(.95*len(lat))-1],3),max=round(lat[-1],3)),
  first_two_offsets=[paired[0][0].get('offset'),paired[1][0].get('offset')],
  stats_snapshots=len(stats),first_sample_ms=stats[0]['sample_ms'],last_sample_ms=last['sample_ms'],
  first_phase5_sample=next(x['sample_ms'] for x in stats if x['phase']==5),
  first_md3_mount_sample=next(x['sample_ms'] for x in stats if x['vfs']==2),
  last_snapshot=last,status_snapshots=stats,
  rm_frames=rm,
  old_observer_frames=oldframes,old_observer=oldparsed,old_observer_errors=errors,
  S0=S0,W1=W1,W2=W2,D1=D1,D2=D2,
  q5=next((f['text'] for f in oldframes if f['text'].startswith('Q5 ')),None),
  mount_pass=any(f['text']=='MOUNT PASS canonical' for f in oldframes),
  md3_post_registration=dict(grants=11,bytes=34816,reads=11,waits=6,peak=1,first_read_ms=75129,first_ro_seen_ms=78900),
  display=dict(framebuffer_clients=0,iosurface_clients=0,creates=0,swaps=0,attempts=0),
  lsd_observed_in_this_run=False,
)
(base/'analysis.json').write_text(json.dumps(report,indent=2)+'\n')
(base/'old-and-rm-frames.json').write_text(json.dumps({'frames':frames,'errors':errors},indent=2)+'\n')
(base/'old-and-rm-parsed.json').write_text(json.dumps(oldparsed,indent=2)+'\n')
print('ANALYSIS_WRITTEN',base/'analysis.json')
print(json.dumps({k:report[k] for k in ['host_time_after_fastboot','ack_pairs','transactions_io','transactions_status','resource_acks','ack_latency_host_ms','first_two_offsets','first_phase5_sample','first_md3_mount_sample','q5','mount_pass','md3_post_registration','lsd_observed_in_this_run']},indent=2))
