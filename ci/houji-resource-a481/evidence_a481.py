#!/usr/bin/env python3
"""A4.8.1 evidence from the single restored-diagnostic RAM-only run."""
from pathlib import Path
import json, runpy, contextlib, io as iomod, statistics, hashlib

P = Path(__file__).resolve().parents[2]
D = P/'outputs/resource-a481'
W = P/'work/a481'
def load(p): return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def rows(p): return [json.loads(x) for x in Path(p).read_text(encoding='utf-8-sig').splitlines() if x.strip()]

tl = rows(D/'timeline.jsonl'); ev = rows(D/'events.jsonl'); ior = rows(D/'io.jsonl'); st = rows(D/'status.jsonl')
allf = load(D/'all-frames.json'); frames = allf['frames']; texts = [x['text'] for x in frames]
gate = load(D/'gate.json'); pre = load(W/'preflight.json'); hfs = load(W/'hfs.json'); rv = load(W/'root-verification.json')
rec = load(W/'artifact/kernel-receipt.json'); pp = load(W/'post-publish.json')
assert tl[0]['stage'] == 'armed' and tl[-1]['stage'] == 'android_recovered' and tl[-1]['boot_completed'] == 1
assert sum(x['stage'] == 'boot_result' for x in tl) == 1
t0 = next(x['time_ns'] for x in tl if x['stage'] == 'boot_result')
def sec(ns): return round((ns-t0)/1e9, 3)
assert allf['errors'] == [] and allf['partial'] is None and len(frames) == 21
assert all(x.get('complete') for x in frames)

by = {}
for x in ior + st: by.setdefault(x['request'], []).append(x)
bad = [k for k,v in by.items() if len(v)!=2 or v[0]['event']!='request' or v[1]['event']!='verified_ack']
assert not bad and sorted(by) == list(range(1, 5982))
for v in by.values():
    assert v[0]['length'] == v[1]['length'] == 262144
    if 'offset' in v[0]: assert v[0]['offset'] == v[1]['offset']
    if 'chunk' in v[0]: assert v[0]['chunk'] == v[1]['chunk']
lat = sorted((v[1]['time_ns']-v[0]['time_ns'])/1e6 for v in by.values())
stats = [x for x in ev if x.get('event') == 'ack_stats']
ra = [x for x in ev if x.get('event') == 'resource_ack']
link = next(x for x in ev if x.get('event') == 'link_closed')
assert len(stats) == 19 and len(ra) == 32 and [x['seq'] for x in ra] == list(range(1,33))
last = stats[-1]
assert last['phase'] == 5 and last['registration_errno'] == 0 and last['resource_verified'] == 32
assert last['md3_requests'] == last['md3_grants'] == last['md3_completed'] == 44
assert last['resource_read'] == 11 and last['files_matched'] == 84 and last['mismatch'] == 0
assert last['queue_full'] == last['timeout'] == last['bad_response'] == 0
assert not link['pending']

# Parse the actual A4.8.1 frames.
s0 = {}
for t in texts:
    if t.startswith('S0 '):
        parts = t[3:].split(','); assert len(parts) == 7
        s0[parts[0]] = dict(state=int(parts[1]), pid=int(parts[2]), first_ms=int(parts[3]),
                            last_ms=int(parts[4]), changes=int(parts[5]), exits=int(parts[6]))
assert set(s0) == set('uslmn')
def parse_comma(t): return t.split(' ',1)[1].split(',')
f0 = parse_comma(next(t for t in texts if t.startswith('F0 ')))
x1s = parse_comma(next(t for t in texts if t.startswith('X1 s,')))
x1u = parse_comma(next(t for t in texts if t.startswith('X1 u,')))
assert x1s[0] == 's' and x1u[0] == 'u'
x1s = x1s[1:]; x1u = x1u[1:]
q5 = [int(x) for x in parse_comma(next(t for t in texts if t.startswith('Q5 ')))]
assert not any(t.startswith(('F1 ','F3 ','C0 ','V0 ','B0 ','K','S1 ','V1','V2','W3 ')) for t in texts)
assert 'W! limit' not in texts and 'W! overflow' not in texts
assert next(t for t in texts if t.startswith('U2')) == 'U2;u,-;l,-'
with contextlib.redirect_stdout(iomod.StringIO()):
    old = runpy.run_path(str(P/'work/analyze-lsd1.py'))['parse'](
        [t for t in texts if t.startswith(('D1 ','D2 ','W1 ','W2 ','W3 '))])
assert old['D1'] == old['D2']
assert old['W1']['SpringBoard']['pid'] == 10
assert old['W2']['SpringBoard'] == 'absent' and old['W2']['backboardd'] == 'absent'
assert old['W2']['runningboardd']['pid'] == 4 and old['W2']['usermanagerd']['pid'] == 9
assert not any(t.startswith('W3 ') for t in texts)
r0 = {m.group(1): m.group(2) for t in texts if (m := __import__('re').fullmatch(r'R0 (\w+) (.*)', t))}
assert r0 == {'pk': 'r=0 sz=133 mode=600 uid=0 gid=0', 'uk': 'r=-1',
              'kd': 'r=0 sz=102 mode=700 uid=0 gid=0', 'ud': 'r=-1'}
h0 = next(x for x in frames if x['text'] == 'H0 helper entered')
h1 = next(x for x in frames if x['text'] == 'H1 report start')
fbyte = next(x for x in frames if x['text'].startswith('F0 '))
assert h0['start_s'] < h1['start_s'] < fbyte['start_s']
assert s0['u']['state'] == 1 and s0['u']['pid'] == 9 and s0['u']['exits'] == 0
assert s0['s']['state'] == 1 and s0['s']['pid'] == 26 and s0['s']['changes'] == 1 and s0['s']['exits'] == 1
assert s0['l']['state'] == 1 and s0['l']['pid'] == 16 and s0['l']['exits'] == 0
assert s0['m'] == dict(state=2, pid=0, first_ms=65193, last_ms=223880, changes=11, exits=6)
assert s0['n'] == dict(state=0, pid=0, first_ms=0, last_ms=0, changes=0, exits=0)
assert f0 == ['10','225069','2','0','0','0','1','1']
assert x1s == ['10','225067','225067','86000000','6']
assert x1u == ['0','0','0','0','0']
assert q5 == [155685,230522,80,0,29,0,2,0,0,0]
assert not any(t.startswith('F1') for t in texts)

image_sha = hashlib.sha256((P/'outputs/resource-a481.img').read_bytes()).hexdigest()
assert image_sha == gate['independent']['image_sha256'] == pre['image_sha256']
helper = rv['helper']
assert helper['sha256'] == '82f1b400d94aae92b579a7ccff65bf36b2e20bc3cb87c99c1a2bcc1abe9aadd7'
assert helper['cdhash'] == '9d6f537b01f541ca636a231f0372f1d43a2e8882'

analysis = {
  'schema': 'houji-a481-analysis-v1',
  'result': 'DIAGNOSTIC_CHAIN_RESTORED_WITH_SPRINGBOARD_ROOT_CAUSE_PARTIAL',
  'identity': {
    'image_sha256': image_sha, 'image_bytes': (P/'outputs/resource-a481.img').stat().st_size,
    'preflight_result': pre['result'], 'gate_result': gate['result'], 'post_publish': pp['status'],
    'helper': helper, 'hfs': hfs, 'kernel': {'sha256': rec['kernel_sha256'], 'commit': rec['commit'],
      'run_id': rec['run_id'], 'reused_from': 'ci/resource-a48-kernel'},
    'boot_args': pre['boot_args']
  },
  'test_scope': {'boot_count': 1, 'ram_only': True, 'duration_seconds': 300,
    'flash_or_erase': False, 'persistent_write': False, 'second_boot': False},
  'timeline_seconds_after_boot_result': {x['stage']: sec(x['time_ns']) for x in tl},
  'pre_boot_id_hash': tl[0].get('pre_boot_id_hash'), 'post_boot_id_hash': tl[-1].get('post_boot_id_hash'),
  'transfer': {
    'total_request_ids': len(by), 'request_range': [min(by), max(by)], 'request_pair_errors': bad,
    'io_lines': len(ior), 'io_requests': sum(1 for x in ior if x['event']=='request'),
    'status_lines': len(st), 'status_requests': sum(1 for x in st if x['event']=='request'),
    'status_text_frames': len(frames), 'text_block_errors': allf['errors'],
    'first_io_host_s': sec(ior[0]['time_ns']), 'last_io_host_s': sec(ior[-1]['time_ns']),
    'last_status_host_s': sec(st[-1]['time_ns']),
    'first_text_host_s': frames[0]['start_s'], 'last_text_end_s': frames[-1]['end_s'],
    'ack_stats_count': len(stats), 'resource_ack_count': len(ra),
    'last_ack_stats_host_s': sec(last['time_ns']), 'last_stats_seq': last['seq'], 'last_sample_ms': last['sample_ms'],
    'link_closed_host_s': sec(link['time_ns']), 'collector_stopped_host_s': sec(next(x['time_ns'] for x in tl if x['stage']=='collector_stopped')),
    'ack_latency_host_ms': {'median': round(statistics.median(lat),3), 'p95': round(lat[int(.95*len(lat))-1],3), 'max': round(lat[-1],3)}
  },
  'liveness': {
    'H0_received': True, 'H0_host_s': h0['start_s'], 'H0_text': h0['text'],
    'H1_received': True, 'H1_host_s': h1['start_s'], 'H1_text': h1['text'],
    'H0_before_optional_observers': True,
    'H0_lifetime_to_first_report_s': round(h1['start_s']-h0['start_s'],3)
  },
  'frames': [{'start_s': x['start_s'], 'end_s': x['end_s'], 'chars': len(x['text']), 'text': x['text']} for x in frames],
  'frame_type_counts': {k: sum(1 for t in texts if t.startswith(k+' ')) for k in ['H0','H1','F0','X1','D1','D2','Q5','S0','W1','W2','MOUNT','U2','R0']},
  'springboard_faultdiag': {
    'F0': {'pid': int(f0[0]), 'read_ms': int(f0[1]), 'attempts': int(f0[2]), 'error': int(f0[3]),
           'trace_count': int(f0[4]), 'trace_bad': int(f0[5]), 'changes': int(f0[6]), 'exits': int(f0[7])},
    'F1_present': False, 'F2_present': False, 'F3_present': False,
    'X1': {'pid': int(x1s[0]), 'seen_ms': int(x1s[1]), 'exit_ms': int(x1s[2]),
           'flags': int(x1s[3],16), 'data': int(x1s[4],16), 'signal': int(x1s[4],16) & 0x7f,
           'signal_name': 'SIGABRT' if (int(x1s[4],16)&0x7f)==6 else None},
    'stack_or_pc_lr_sp_fp': None, 'abort_reason': None,
    'detail': 'No parseable userabort/usertrap SpringBoard record: F0 trace_count=0, bad=0, F1 absent. The earlier A4.7 PID10 wait data=6 SIGABRT is reconfirmed by X1 at this run.'
  },
  'service_lifecycle_s0': s0,
  'q5': dict(begin_ms=q5[0],end_ms=q5[1],polls=q5[2],queue_errors=q5[3],event_count=q5[4],dropped=q5[5],
             fd_sb_attempts=q5[6],fd_um_attempts=q5[7],fd_sb_other=q5[8],fd_um_other=q5[9]),
  'x1_usermanagerd': {'pid': int(x1u[0]), 'flags': int(x1u[3],16) if len(x1u)>3 else 0, 'data': int(x1u[4],16) if len(x1u)>4 else 0},
  'display_d1': old['D1'], 'display_d2': old['D2'],
  'waitio_w1': old['W1'], 'waitio_w2': old['W2'], 'waitio_w3_present': False,
  'waitio_note': 'W3 on_um_exit not triggered because usermanagerd did not exit (X1 u zero, S0 u exits=0); no W! limit/overflow.',
  'r0': r0, 'u2': {'text': 'U2;u,-;l,-', 'present': True, 'pc_lr_summary_present': False,
                    'meaning': 'No ustacks line was present in the captured snapshot (no ustacks fired/captured text); no session/PC claim.'},
  'storage_last_snapshot': {k:last[k] for k in ['phase','device','registration_errno','resource_verified','vfs','md2_vfs','md2_requests','md2_grants','md2_completed','md2_depth','md2_failed','md2_rejected','md2_timeouts','md2_queue_full','md2_waits','md2_wait_us','md2_peak','md2_bytes','md2_pressure','md2_first_read_ms','md3_requests','md3_grants','md3_completed','md3_depth','md3_failed','md3_rejected','md3_timeouts','md3_queue_full','md3_waits','md3_wait_us','md3_peak','md3_bytes','md3_first_read_ms','resource_read','files_matched','mismatch','queue_full','timeout','bad_response']},
  'storage_observation': 'Last received ack_stats is sample_ms=278500 at host 273.234s: requests=5877, grants=5876, completed=5875, depth=1; md3 44/44/44, files_matched=84, mismatch=0, no queue_full/timeout/bad_response. It is a live snapshot, not a drained terminal sample; the report completed at 288.593s before the next periodic ack snapshot.',
  'milestones': {
    'M0': 'PASS: image SHA/page CRC validated; fastboot boot rc0, USB hello/5981 paired requests',
    'M1': 'PASS for observed storage baseline: 84/84 files at last stats, md3 44/44/44, zero errors; last snapshot depth=1, no post-report terminal snapshot',
    'M2': 'PASS: H0 helper entered received at 56.750s; H1 report start at 225.375s',
    'M3': 'PASS: 21 complete status text frames with zero decoder errors',
    'M4': 'PASS: S0(u,s,l,m,n), X1(s,u), Q5 restored; F0 present',
    'M5': 'PASS: D1=D2 (FB opens/IOSurface attempts/creates/swaps/copies all 0); W1/W2 received; W3 not triggered because usermanagerd did not exit',
    'M6': 'PARTIAL: first PID10 exit at 225067ms (wait status signal 6 SIGABRT) and restart to PID26 confirmed; later absence before W2; PC/LR/SP/FP/stack/abort reason NOT obtained (trace_count=0)',
    'M7': 'PASS(actual states): S0 u state1 pid9, lsd state1 pid16, containermanagerd state2 (first 65193,last223880,changes11,exits6); containermanagerd_system state0 not observed; U2 PC/LR not available',
    'M8': 'PASS: S0 u still alive with no exits; lsd state1; R0 pk/kd/uk/ud unchanged from A4.7 (uk/ud absent, pk 133/600, kd 102/700); root closure intact',
    'M9': 'NO_CLIENT_CALLS: D1/D2 FB/IOSurface all zero; no graphics evidence because none triggered',
    'M10': 'PASS: Android recovery boot_completed=1, boot_id changed; one fastboot boot, no flash/erase/persistent write'
  },
  'limitations': [
    'The central remaining gap is SpringBoard root cause: fd_sb.trace.count=0, F0 present, no userabort line parsed. The source-level hook is called from the patched __pthread_kill path; a different SIGABRT delivery route can yield signal 6 without that record. This is a hypothesis, not proven.',
    'The second SpringBoard exit (PID26) is inferred from last-alive S0 at 230521 and absence in W2 at 236790; exit time/signal and stack for PID26 were not captured because fd_sb locks first PID10.',
    'U2 shows both targets missing. No usermanagerd PC/LR or session-positive evidence was obtained; no conclusion that session is ready.',
    'Containermanagerd status observed via S0, but no startup text/registration/MachServices or stack was captured.'
  ]
}
(D/'analysis.json').write_text(json.dumps(analysis, indent=2)+'\n')

(D/'springboard-exit.json').write_text(json.dumps({
  'schema':'houji-a481-springboard-exit-v1',
  'result':'LIFECYCLE_AND_SIGNAL_CONFIRMED__ROOT_CAUSE_NOT_OBTAINED',
  'run': {
    'image_sha256': image_sha, 'kernel_sha256': rec['kernel_sha256'], 'helper_sha256': helper['sha256']},
  'observed': {
    's0_s': s0['s'],
    'first_exit': {'pid': int(x1s[0]), 'exit_ms': int(x1s[2]), 'seen_ms': int(x1s[1]),
                   'flags': x1s[3], 'data': x1s[4], 'wait_signal': 6, 'signal_name': 'SIGABRT'},
    'F0': analysis['springboard_faultdiag']['F0'],
    'F1_PC_LR_SP_FP_stack': None, 'trace_count': 0, 'bad': 0,
    'W1': old['W1'], 'W2': old['W2'],
  },
  'lifecycle': {
    'first_seen_ms': s0['s']['first_ms'], 'final_current_pid': s0['s']['pid'],
    'observed_changes_total': s0['s']['changes'], 'observed_exits_total': s0['s']['exits'],
    'last_seen_ms': s0['s']['last_ms'],
    'sequence_evidence': 'First observed exit is PID10 at 225067ms with SIGABRT. S0 s final current=26, total changes=1, exits=1 at last poll 230521ms. W2 at 236790ms reports SpringBoard absent (and backboardd absent).',
    'second_disappearance': 'PID26 was not present at W2 (236790ms); time/signal/stack were not captured after the late loop. The exact second exit time is after last S0 poll 230521ms and before W2 sample 236790ms.',
    'launchd_restart': 'A new SpringBoard PID26 followed PID10 within the late loop; whether launchd respawned it specifically was not independently logged in this run.'
  },
  'interpretation': [
    'The exit is not a normal exit: X1 data=6 is SIGABRT (wait status), not SIGSEGV (would be 11) or SIGKILL (9). This matches the A4.7 PID10 exit.',
    'No PC/LR/SP/FP, abort reason, or call stack was delivered because the kernel did not produce a parseable SpringBoard userabort/usertrap record in fd_sb snapshot (F0 trace count=0, F1 absent). Do not infer a stack.',
    'The kernel hook known from the 23G90 source is in the patched __pthread_kill SIGABRT path; an external kill/other delivery path would not produce this record. This is a hypothesis for future isolation, not an established cause in this run.',
    'There is no evidence here that containermanagerd caused the exit; CM stopped exiting/being absent at last snapshot (state=2), but the lifecycle of CM and SpringBoard cannot establish causality.'
  ],
  'milestone_M6': 'PARTIAL'
}, indent=2)+'\n')

sm = {
  'schema':'houji-a481-session-analysis-v1',
  'result':'USERMANAGERD_ALIVE__NO_SESSION_OR_PC_EVIDENCE',
  'observed': {
    's0_u': s0['u'], 'x1_u': analysis['x1_usermanagerd'],
    'w1_usermanagerd': old['W1']['usermanagerd'], 'w2_usermanagerd': old['W2']['usermanagerd'],
    'u2': 'U2;u,-;l,-', 'ustacks_lines_captured': False
  },
  'interpretation': [
    'usermanagerd PID9 is alive at the last poll 230521ms, changes=0, exits=0; W1 and W2 each show waiting=2 with the same PID and no abort flags.',
    'No QUS/U2 PC/LR was captured: no ustacks line was present in the snapshot. This may reflect timer firing/log retention; it was not separately measured. No CFRunLoop or session-ready assertion is made.',
    'usersession.kb and UserManagement remain absent (R0 uk=-1, ud=-1); no positive session initialization evidence.'
  ]
}
(D/'session-analysis.json').write_text(json.dumps(sm,indent=2)+'\n')

lq = {
  'schema':'houji-a481-lsd-query-v1',
  'result':'LSD_ALIVE__QUERY_NOT_OBSERVED',
  'observed': {'s0_l': s0['l'], 'u2': 'U2;l,-',
               'lsd_abort_records_in_F0_or_X1': 'none for lsd',
               'lsd_lifecycle': 'state1 PID16 at last poll 230521ms, changes1, exits0'},
  'interpretation': [
    'lsd remained alive through the late observation window; no lsd exit was recorded in this run.',
    'No lsd ustacks PC/LR (U2 l missing) and no container query result/error was captured. Container query success is NOT established; M6/M7 here mean only lifecycle observation, not query success.'
  ]
}
(D/'lsd-query.json').write_text(json.dumps(lq,indent=2)+'\n')

reg = {
  'schema':'houji-a481-helper-regression-v1',
  'confirmed': [
    'A4.8 produced zero status text frames and stopped receiving I/O at host 265.844s, with 4636 paired requests and 84/84 files at its last snapshot.',
    'After reverting A4.8-only helper/report additions to the A4.7 base (while keeping CM 8-service tracking and the A4.8 diagnostic kernel), A4.8.1 produced H0 at 56.750s, H1 at 225.375s and 21 complete frames. This confirms the regression was in the A4.8 diagnostic-helper/report change surface (or its interaction with the A4.8 boot args), not in the kernel/storage/CM-closure baseline.',
    'H0/H1 were emitted independently: H0 after the verified md2 mount and before observe_resource_mount/observe_userstate/observe_late_life; H1 before any state detail. Both arrived and the full chain followed.',
    'The A4.8 helper path had a synchronous bootstrap_look_up probe before its first Z0 and an append helper with an unsigned-underflow boundary. Both were removed; no bootstrap or unbounded/blocking service query exists in the A4.8.1 helper. This is a successful rollback, not direct proof of which A4.8 function stopped.'
  ],
  'not_confirmed': [
    'The single point that caused the A4.8 hang is NOT proven. A4.8 never emitted a status frame or helper crash/stack; there was no device-side log for it. The bootstrap probe and append-buffer boundary remain code-level suspects only.',
    'A4.8.1 also removed applog=1 (to avoid kmsg rollover) and moved ustacks_at to 220; therefore the recovery is not a strictly isolated one-variable A/B test.'
  ],
  'a48_only_changes_removed_or_reworked': [
    'a48_probe_mach / synchronous bootstrap_look_up (removed entirely)',
    'a48_poll_kmsg every late loop iteration (removed)',
    'a48_append_unique + persistent SB/CM/session capture buffers (removed)',
    'a48 4-event persistent SpringBoard array / context ring (removed)',
    'a48 compact Z0-Z2 replacement protocol, QUS/QSBX post streams, USTACKS summary protocol (replaced by minimal A4.7 frames with H0/H1/U2)',
    'A4.8 applog=1 boot arg (removed in A4.8.1); ustacks_at=180 (changed to 220); applog=0'
  ],
  'kept_from_a48': ['diagnostic-only kernel commit 9b2a8fbf243e1071f78f510ac7258ee50fed0176 (identical overlay test scope)',
                    '8-service userstate structure adding containermanagerd and containermanagerd_system',
                    'H0/H1 new short liveness records (added in a481, not in a48)',
                    'minimal SpringBoard parser and compact F1/S0 changes'],
  'a481_recovery_evidence': {
    'frames': 21, 'H0': h0, 'H1': h1, 'first_report_after_H0_s': round(h1['start_s']-h0['start_s'],3),
    'last_frame_end_s': frames[-1]['end_s'], 'status_requests': analysis['transfer']['status_requests'],
    'storage_last': analysis['storage_last_snapshot']
  },
  'tests': ['a481_parse_test_asan','a481_ustack_test_asan','a481_report_test_asan','offline_checks'],
  'root_cause_status': 'REGRESSION_REMOVED_BY_ROLLBACK__SINGLE_CAUSE_UNCONFIRMED'
}
(D/'helper-regression.json').write_text(json.dumps(reg,indent=2)+'\n')

print('A481_EVIDENCE_WRITTEN frames',len(frames),'host',frames[0]['start_s'],frames[-1]['end_s'])
