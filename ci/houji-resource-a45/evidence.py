"""Structured A4.5 evidence summary."""
from pathlib import Path
import json,statistics,runpy,contextlib,io as iomod

P=Path(__file__).resolve().parents[2]; D=P/'outputs/resource-a45'
def load(p): return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def rows(p): return [json.loads(x) for x in Path(p).read_text(encoding='utf-8-sig').splitlines()]
tl=rows(D/'timeline.jsonl'); ev=rows(D/'events.jsonl'); ior=rows(D/'io.jsonl'); strw=rows(D/'status.jsonl')
pre=load(P/'work/a45/preflight.json'); gate=load(D/'gate.json'); hfs=load(P/'work/a45/hfs.json'); rootv=load(P/'work/a45/root-verification.json')
assert tl[0]['stage']=='armed' and tl[-1]['stage']=='android_recovered'
assert sum(x['stage']=='boot_result' for x in tl)==1 and tl[-1]['boot_completed']==1
t0=next(x['time_ns'] for x in tl if x['stage']=='boot_result')
def sec(ns): return round((ns-t0)/1e9,4)
assert pre['image_sha256']==load(D/'gate.json')['independent']['image_sha256']
assert gate['result']=='PASS' and gate['independent']['result']=='PASS'

byid={}
for x in ior+strw: byid.setdefault(x['request'],[]).append(x)
assert sorted(byid)==list(range(1,5774)) and len(byid)==5773
paired=[]; pending=[]
for k,v in sorted(byid.items()):
    if len(v)==2:
        assert v[0]['event']=='request' and v[1]['event']=='verified_ack'
        assert v[0]['length']==v[1]['length']==262144
        if 'chunk' in v[0]: assert v[0]['chunk']==v[1]['chunk']
        paired.append((v[0],v[1]))
    else: pending.append(k)
assert len(paired)==5772 and pending==[5773]
assert len(ior)==7208 and len(strw)==4337
assert sum(x['event']=='resource_ack' for x in ev)==32
assert [x['seq'] for x in ev if x['event']=='resource_ack']==list(range(1,33))
lat=sorted((b['time_ns']-a['time_ns'])/1e6 for a,b in paired)
stats=[x for x in ev if x['event']=='ack_stats']; assert len(stats)==18 and stats[-1]['sample_ms']==293979
last=stats[-1]
assert last['phase']==5 and last['device']==3 and last['registration_errno']==0 and last['resource_verified']==32
assert last['vfs']==2 and last['md2_vfs']==2 and last['first_md3_ro_ms']==61881 and last['md3_first_read_ms']==61219
assert last['md2_requests']==last['md2_grants']==5506 and last['md2_completed']==5505
assert last['md2_waits']==2692 and last['md2_wait_us']==160944150 and last['md2_peak']==5 and last['md2_bytes']==232021744
assert last['md2_failed']==last['md2_rejected']==last['md2_timeouts']==last['md2_queue_full']==0
assert last['md3_requests']==last['md3_grants']==last['md3_completed']==44
assert last['md3_waits']==1 and last['md3_wait_us']==32912 and last['md3_bytes']==8423424 and last['resource_read']==11
assert last['md3_failed']==last['md3_rejected']==last['md3_timeouts']==last['md3_queue_full']==0
assert last['files_matched']==84 and last['mismatch']==0 and last['queue_full']==last['timeout']==last['bad_response']==0
assert last['map0']==last['map1']==0xffffffff and last['map2']==0xfffff

allf=load(D/'all-frames.json'); frames=allf['frames']; assert not allf['errors']
assert len(frames)==21 and sum(f['complete'] for f in frames)==20
complete=[f for f in frames if f['complete']]; partial=[f for f in frames if not f['complete']]
assert len(partial)==1 and partial[0]['request']==5601 and partial[0]['text'].startswith('TE4 ')
assert frames[-1]['request']==5601 and frames[-1]['start_s']>296
oldframes=[f for f in complete if f['text'].startswith(('F0 ','X1 ','D1 ','D2 ','B0 ','Q5 ','S0 ','W1 ','W2 ','W3 ','MOUNT PASS'))]
with contextlib.redirect_stdout(iomod.StringIO()):
    oldmod=runpy.run_path(str(P/'work/analyze-lsd1.py')); old=oldmod['parse']([f['text'] for f in oldframes])
assert old['S0']['l']=={'state':2,'pid':0,'ever':1,'first_ms':151449,'last_ms':180976,'span_ms':29527,'early_seen':1,'late_seen':8,'polls':83,'early_changes':0,'early_exits':0,'late_changes':13,'late_exits':7}
assert old['S0']['u']['first_ms']==71424 and old['S0']['u']['last_ms']==166192 and old['S0']['u']['late_exits']==1
assert old['S0']['s']['pid']==9 and old['S0']['s']['state']==1 and old['S0']['s']['late_exits']==0
assert old['W1']['SpringBoard']['waiting']==0 and old['W1']['SpringBoard']['uninterruptible']==1
assert old['W2']['SpringBoard']['waiting']==3 and old['W2']['SpringBoard']['uninterruptible']==0
assert old['W3']['SpringBoard']['waiting']==1 and old['W3']['SpringBoard']['uninterruptible']==1
assert old['D1']==old['D2'] and all(old['D1'][k]==0 for k in ('opens','clients','surface_clients','attempts','creates','swaps','copies'))
q5=[f['text'] for f in complete if f['text'].startswith('Q5 ')][0]
q5v=[int(x) for x in q5.split(' ',1)[1].split(',')]
assert q5v[:6]==[151467,230158,83,0,23,0]   # count=23, dropped=0 (A4.4: 12,11)
v0=[f['text'] for f in complete if f['text'].startswith('V0 ')][0]
a,b=v0.split(' ',1)[1].split(';')
evoff=[int(x) for x in a.split(',')]; lev=[int(x) for x in b.split(',')]
assert evoff==[52979,0,1,1,0,1] and lev==[114988,17,1,18,0,1]
assert evoff[5]==1 and lev[5]==1
v1u=[f['text'] for f in complete if f['text'].startswith('V1E u,')][0]
v2u=[f['text'] for f in complete if f['text'].startswith('V2E u,')][0]
assert v1u=='V1E u,8,f2fc000,5'
assert v2u=='V2E u,8,24223d640,102d4ec4c,102d86df8,103148c1c,0'
texts=[{'tag':f['text'].split(' ',1)[0],'body':f['text'].split(' ',1)[1] if ' ' in f['text'] else '',
        'current':f['text'],'complete':f['complete'],'length':len(f['text'].split(' ',1)[1]) if ' ' in f['text'] else 0}
       for f in frames if f['text'].startswith('T')]
assert [t['tag'] for t in texts]==['TL6','TE0','TE3','TE4'] and texts[-1]['complete'] is False
assert not any(t['complete'] and ('userabort_detail' in t['body'] or 'userabort_str' in t['body']) for t in texts)
um=load(D/'usermanagerd-stack.json')
assert um['usermanagerd_slide']=='0x2d30000' and um['frames'][1]['return_after_call_at']=='0x10001ec48'
assert '_abort_with_reason' in um['frames'][1]['call_instruction']
assert 'Daemon failed to load persona manifest.' in um['frames'][1]['caller_function_literals']

report=dict(
 image_sha256=pre['image_sha256'],image_bytes=pre['image_bytes'],kernel_sha256=load(P/'work/a45/artifact/kernel-receipt.json')['kernel_sha256'],
 kernel_commit=load(P/'work/a45/artifact/kernel-receipt.json')['commit'],kernel_run_id=load(P/'work/a45/artifact/kernel-receipt.json')['run_id'],
 helper=rootv['helper'],preflight_boot_args=pre['boot_args'],
 timeline={x['stage']:sec(x['time_ns']) for x in tl}, pre_boot_id_hash=tl[0]['pre_boot_id_hash'],post_boot_id_hash=tl[-1]['post_boot_id_hash'],
 ack=dict(requests=len(byid),paired=len(paired),pending=pending,io_rows=len(ior),status_rows=len(strw),
   io_pairs=len(ior)//2,status_pairs=len(strw)//2,resource_acks=32,
   latency_ms=dict(median=round(statistics.median(lat),3),p95=round(lat[int(.95*len(lat))-1],3),max=round(lat[-1],3))),
 stats_snapshots=len(stats),last_sample_ms=last['sample_ms'],last_snapshot=last,
 frames=frames,frame_counts=dict(total=len(frames),complete=20,partial=1,decode_errors=[]),
 v0=dict(early=dict(log_bytes=evoff[0],lsd_lines=evoff[1],um_lines=evoff[2],abort_total=evoff[3],trap_lines=evoff[4],exception_log_seen=evoff[5]),
         late=dict(log_bytes=lev[0],lsd_lines=lev[1],um_lines=lev[2],abort_total=lev[3],trap_lines=lev[4],exception_log_seen=lev[5])),
 v1e_usermanagerd=v1u,v2e_usermanagerd=v2u,usermanagerd_stack=um,texts=texts,
 partial_text=partial[0]['text'],partial_request=partial[0]['request'],
 q5=q5,q5_values=q5v,old_observer=old,
 lsd_failure=dict(stack_lines=lev[1],first_pid=14,saved_x20='0x1010727e0',saved_x19='0x1010719a0',
   error_string_received=False,error_detail_received=False,
   note='TL6 saved slot arrived; no userabort_str/userabort_detail T record was sent. The 540-char budget was exhausted during partial TE4. The actual container error domain/code/description is therefore not confirmed.'),
 compare_to_a44=dict(q5_count_dropped_a44=[12,11],q5_count_dropped_a45=[23,0],late_kmsg_bytes_a44=103958,late_kmsg_bytes_a45=114988,
   kmsg_bytes_delta=11030,usermanagerd_userabort_a44=0,usermanagerd_userabort_a45=1,usermanagerd_stack_a45_frames='5 parsed; 2 mapped usermanagerd frames + 1 libsystem_kernel + 1 unresolved + 0 terminator'),
 limitations=['A4.5 received one partial TE4 text frame due the 540-char/limited host window; the last status request 5773 is unpaired.',
   'No printable lsd container-error string line reached the host and no detail line was transmitted; x20 slot value alone does not reveal domain/code/text.',
   'The usermanagerd stack has two confirmed code positions; the third nonzero address is outside the executable and is not claimed as a symbol.',
   'A4.5 did not modify userland or persona/container dependencies; no functional fix was attempted in this diagnostic candidate.'])
(D/'analysis.json').write_text(json.dumps(report,indent=2)+'\n')
print('A45_ANALYSIS_WRITTEN')
print(json.dumps({k:report[k] for k in ['kernel_commit','kernel_run_id','ack','v0','usermanagerd_stack','texts']},indent=2)[:3000])
