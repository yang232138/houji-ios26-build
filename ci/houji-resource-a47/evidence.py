#!/usr/bin/env python3
"""A4.7 evidence summary from the single RAM-only run."""
from pathlib import Path
import contextlib
import hashlib
import io
import json
import re
import runpy
import statistics

P = Path(__file__).resolve().parents[2]
D = P/'outputs/resource-a47'
W = P/'work/a47'

def load(p):
    return json.loads(Path(p).read_text(encoding='utf-8-sig'))

def rows(p):
    return [json.loads(x) for x in Path(p).read_text(encoding='utf-8-sig').splitlines()]

tl = rows(D/'timeline.jsonl')
ev = rows(D/'events.jsonl')
ior = rows(D/'io.jsonl')
st = rows(D/'status.jsonl')
frames = load(D/'all-frames.json')['frames']
texts = [f['text'] for f in frames]
assert len(frames) == 19 and all(f.get('complete') is True for f in frames)
assert not load(D/'all-frames.json').get('partial')
assert load(D/'all-frames.json').get('errors') == []
assert tl[0]['stage'] == 'armed' and tl[-1]['stage'] == 'android_recovered' and tl[-1]['boot_completed'] == 1
assert sum(x['stage'] == 'boot_result' for x in tl) == 1
assert len(tl) == 8
t0 = next(x['time_ns'] for x in tl if x['stage'] == 'boot_result')
def sec(ns):
    return round((ns-t0)/1e9, 3)
timeline = {x['stage']: sec(x['time_ns']) for x in tl}
timeline_abs = {x['stage']: x['at'] for x in tl}
pre = load(W/'preflight.json')
gate = load(D/'gate.json')
hfs = load(W/'hfs.json')
rv = load(W/'root-verification.json')
pp = load(W/'post-publish.json')
meta = load(P/'outputs/resource-a47.json')
assert pre['result'] == 'PASS' and gate['result'] == 'PASS' and rv['status'] == 'PASS' and pp['status'] == 'PASS'
image_sha = hashlib.sha256((P/'outputs/resource-a47.img').read_bytes()).hexdigest()
assert pre['image_sha256'] == gate['independent']['image_sha256'] == image_sha
assert meta['sha256']['image'] == image_sha
assert pre['boot_args'].endswith('ustacks=usermanagerd ustacks_at=160 ustacks_threads=1 ustacks_count=1 applog=1')

# All status and ordinary requests are pair-complete.
by = {}
for x in ior+st:
    by.setdefault(x['request'], []).append(x)
assert sorted(by) == list(range(1, 6105)) and all(len(v) == 2 for v in by.values())
for v in by.values():
    assert v[0]['event'] == 'request' and v[1]['event'] == 'verified_ack'
    assert v[0]['length'] == v[1]['length'] == 262144
    if 'chunk' in v[0]:
        assert v[0]['chunk'] == v[1]['chunk']
    if 'offset' in v[0]:
        assert v[0]['offset'] == v[1]['offset']
lat = sorted((v[1]['time_ns']-v[0]['time_ns'])/1e6 for v in by.values())
assert len(ior) == 9400 and len(st) == 2808 and len(by) == 6104
stats = [x for x in ev if x['event'] == 'ack_stats']
last = stats[-1]
assert len(stats) == 20
assert sum(x['event'] == 'resource_ack' for x in ev) == 32
assert [x['seq'] for x in ev if x['event'] == 'resource_ack'] == list(range(1, 33))
assert last['phase'] == 5 and last['device'] == 3 and last['registration_errno'] == 0
assert last['vfs'] == 2 and last['md2_vfs'] == 2 and last['resource_verified'] == 32
assert last['sample_ms'] == 294254 and last['files_matched'] == 84 and last['mismatch'] == 0
assert last['md2_requests'] == last['md2_grants'] == last['md2_queued'] == last['md2_dequeued'] == 6088
assert last['md2_completed'] == 6087 and last['md2_depth'] == 0 and last['md2_failed'] == 0
assert last['md2_waits'] == 4042 and last['md2_wait_us'] == 290355509 and last['md2_peak'] == 6
assert last['md2_bytes'] == 305691897 and last['md2_pressure'] == 1721
assert last['md2_first_read_ms'] == 61532 and last['first_pid1_launchd_ms'] == 59139
assert last['md3_requests'] == last['md3_grants'] == last['md3_completed'] == 44
assert last['md3_bytes'] == 8423424 and last['md3_waits'] == 6 and last['md3_wait_us'] == 295369
assert last['resource_read'] == 11 and last['md3_first_read_ms'] == 62921 and last['first_md3_ro_ms'] == 64146
assert last['queue_full'] == last['timeout'] == last['bad_response'] == 0
assert last['md2_rejected'] == last['md3_rejected'] == last['md2_timeouts'] == last['md3_timeouts'] == 0
assert last['md2_queue_full'] == last['md3_queue_full'] == 0
link = next(x for x in ev if x['event'] == 'link_closed')
assert sec(link['time_ns']) == 322.359

def frame(prefix):
    return next(t for t in texts if t.startswith(prefix))

c0 = frame('C0 ')
assert c0 == 'C0 E:l0/0/0:u0/0/0;L:l0/0/0:u0/0/0'
v0s = frame('V0 ').split(' ', 1)[1].split(';')
v0 = {'early': [int(x) for x in v0s[0].split(',')], 'late': [int(x) for x in v0s[1].split(',')]}
assert v0['early'] == [47841, 0, 0, 0, 0, 1]
assert v0['late'] == [131073, 0, 0, 0, 0, 0]

# The old parser handles D1/D2/W1/W2/S0 and reports the important state.
with contextlib.redirect_stdout(io.StringIO()):
    old = runpy.run_path(str(P/'work/analyze-lsd1.py'))['parse'](
        [t for t in texts if t.startswith(('F0 ', 'F1 ', 'X1 ', 'D1 ', 'D2 ', 'B0 ', 'Q5 ', 'S0 ', 'W1 ', 'W2 ', 'W3 ', 'MOUNT PASS'))])
assert old['S0']['u'] == {'state': 1, 'pid': 9, 'ever': 1, 'first_ms': 73341, 'last_ms': 231346,
                          'span_ms': 158005, 'early_seen': 9, 'late_seen': 79, 'polls': 79,
                          'early_changes': 0, 'early_exits': 0, 'late_changes': 0, 'late_exits': 0}
assert old['S0']['s'] == {'state': 1, 'pid': 28, 'ever': 1, 'first_ms': 73341, 'last_ms': 231346,
                          'span_ms': 158005, 'early_seen': 9, 'late_seen': 79, 'polls': 79,
                          'early_changes': 0, 'early_exits': 0, 'late_changes': 2, 'late_exits': 2}
assert old['S0']['l'] == {'state': 1, 'pid': 16, 'ever': 1, 'first_ms': 164498, 'last_ms': 231346,
                          'span_ms': 66848, 'early_seen': 0, 'late_seen': 69, 'polls': 79,
                          'early_changes': 0, 'early_exits': 0, 'late_changes': 1, 'late_exits': 0}
assert old['D1'] == old['D2']
assert old['D1'] == {'node': 'added', 'fb_pub': 1, 'opens': 0, 'clients': 0, 'in_mask': 0, 'out_mask': 0,
                     'surface_pub': 1, 'surface_clients': 0, 'attempts': 0, 'creates': 0,
                     'bb': 0, 'sb': 0, 'swaps': 0, 'copies': 0}
assert old['W1']['ms'] == 153358 and old['W2']['ms'] == 244588
assert old['W1']['usermanagerd']['pid'] == 9 and old['W1']['usermanagerd']['waiting'] == 2
assert old['W2']['usermanagerd']['pid'] == 9 and old['W2']['usermanagerd']['waiting'] == 2
assert old['W1']['SpringBoard']['pid'] == 10 and old['W1']['backboardd']['pid'] == 7
assert old['W2']['SpringBoard'] == 'absent' and old['W2']['backboardd'] == 'absent'
assert old['W1']['runningboardd']['pid'] == 4 and old['W2']['runningboardd']['pid'] == 4
assert not any(t.startswith('W3 ') for t in texts) and 'W! limit' not in texts
assert not any(t.startswith(('K', 'S1 ', 'QSS ', 'QUS ', 'V1', 'V2')) for t in texts)
q5 = [int(x) for x in frame('Q5 ').split(' ', 1)[1].split(',')]
assert q5 == [153377, 231346, 79, 0, 19, 0, 2, 0, 2, 0]
f0 = frame('F0 ')
assert f0 == 'F0 10,222664,2,0,0,0,1,1'
x1s = frame('X1 s,')
assert x1s == 'X1 s,10,222658,222664,86000000,6'
assert frame('X1 u,') == 'X1 u,0,0,0,0,0'
assert frame('B0 ') == 'B0 0,0,0,0,0,0,0,0'
r0 = {m.group(1): m.group(2) for t in texts if (m := re.fullmatch(r'R0 (\w+) (.*)', t))}
assert r0 == {'pk': 'r=0 sz=133 mode=600 uid=0 gid=0', 'uk': 'r=-1',
              'kd': 'r=0 sz=102 mode=700 uid=0 gid=0', 'ud': 'r=-1'}
frame_order = [(f['start_s'], f['text'].split()[0]) for f in frames]
assert [x[1] for x in frame_order] == ['C0', 'V0', 'F0', 'X1', 'D1', 'D2', 'X1', 'B0', 'Q5', 'S0', 'S0', 'S0',
                                      'W1', 'W2', 'MOUNT', 'R0', 'R0', 'R0', 'R0']

inst = load(W/'system-install.json')
dinst = load(W/'data-install.json')
cm_files = [f for f in inst['container_manager_files'] if f['kind'] == 'file']
assert len(cm_files) == 35 and len([f for f in inst['container_manager_files'] if f['kind'] == 'directory']) == 6
assert inst['helper_sha256'] == rv['helper']['sha256'] == '3056188ed7484b737341060b515abf0ee632b44c6200a97bf72a8614bf8f8844'
assert len(dinst['added_empty_directories']) == 23
assert load(W/'expected.json')['commit'] == 'e56e0d6a593bb71836818e6b0663afc2c6ff577a'

kernel_sha = load(W/'artifact/kernel-receipt.json')['kernel_sha256']
kernel_commit = load(W/'artifact/kernel-receipt.json')['commit']
kernel_run = load(W/'artifact/kernel-receipt.json')['run_id']
helper = rv['helper']

lsd_query = {
    'schema': 'houji-a47-lsd-query-v1',
    'result': 'NO_ABORT_OBSERVED__SUCCESS_NOT_DIRECTLY_PROVEN',
    'before_a46': {
        's0_l': {'state': 2, 'pid': 13, 'first_ms': 172217, 'last_ms': 221815, 'span_ms': 49598,
                 'early_seen': 0, 'late_seen': 11, 'polls': 66, 'late_changes': 15, 'late_exits': 8},
        'userabort_total_late': 16, 'lsd_lines_late': 16,
        'abort_detail': 'userabort_detail: lsd[13] pc=0x24f0f81d0 lr=0x1ff07d7dc sp=0x16f2e3220',
        'abort_saved': 'userabort_saved: lsd[13] x20=0x10134b1d0 x19=0x101349950',
        'userabort_str_present': False,
        'stack_first_unslid': '0x18f0defcc', 'stack_frame_count': 11,
        'stack_matches_a44': True,
        'error_domain_code_description': None
    },
    'a47': {
        'c0': c0, 'v0': v0,
        'userabort_records_early_late': {'lsd': 0, 'usermanagerd': 0, 'total': 0},
        's0_l': old['S0']['l'],
        's0_s': old['S0']['s'],
        'w1': old['W1'], 'w2': old['W2'],
        'frame_count': len(frames),
        'f0': f0, 'x1_s': x1s, 'q5': q5, 'd1_d2': old['D1'],
        'w3_present': False, 'w_limit_present': False
    },
    'change_since_a46': [
        'Added 35 original-donor containermanagerd closure files and 6 framework directories to System.',
        'Added 23 empty container/installd/directory entries to Data; persona manifest was retained.',
        'Kernel received new saved-state gregs/raw/heap diagnostics (unused because no abort record was produced).',
        'Helper was rescheduled so C0/V0 are early and K/stacks/session/R0 come after fd_report.'
    ],
    'observations': [
        'The A4.6 lsd SIGABRT/exit loop was not reproduced: in A4.7 the only lsd observation is state=1, PID16, first=164.498s, last=231.346s, late_changes=1, late_exits=0.',
        'C0 shows zero lsd detail/saved/string lengths in both snapshots; V0 abort_total is 0 in both. No K/S1/V stack for lsd was produced.',
        'No W3 frame exists because the third W sample is on_um_exit; usermanagerd had no exit. No W! limit was emitted: W1 and W2 were delivered.',
        'The late kmsg snapshot is saturated: V0 late log_bytes=131073 and exception_log_seen dropped from 1 to 0. Therefore absence of a userabort text in that snapshot cannot alone prove no earlier lsd abort; S0 lifecycle observations are the stronger evidence.',
        'Success of the container query is not directly observed. lsd staying alive/no abort is consistent with the containermanagerd closure fixing the failure, but could also be consistent with a query waiting/retrying without aborting. No returned path/container or error domain/code/description was captured.'
    ],
    'undetermined': ['container query return object/path', 'error domain/code/localized description', 'containermanagerd process start/service registration', 'causal proof of the service addition'],
    'next_minimal_probe_if_continued': 'Capture thread stacks for lsd (not just usermanagerd), avoid applog flood, and add explicit containermanagerd PID/service/checkin observation before using a second boot.'
}
(D/'lsd-query.json').write_text(json.dumps(lsd_query, indent=2) + '\n')

container_dependency = {
    'schema': 'houji-a47-container-dependency-v1',
    'base_build': '23G90 (iPhone OS 26.6.2)',
    'lsd_query_dependency': {
        'library': '/usr/lib/system/libsystem_containermanager.dylib',
        'missing_services_in_a46': ['com.apple.containermanagerd', 'com.apple.containermanagerd.system', 'com.apple.containermanagerd.upcall'],
        'a46_evidence': ['lsd userabort stack passed through CoreServices container-query paths',
                         'containermanagerd binary/plist/jobs absent; old ReportCrash attempts also retried container-manager XPC'],
        'prior_attempt_caveat': 'attempts14-18 (before persona fix) added containermanagerd and it repeatedly crashed silently; that was not proof the dependency was unnecessary.'
    },
    'added_system_files': cm_files,
    'added_system_directories': [f for f in inst['container_manager_files'] if f['kind'] == 'directory'],
    'donor_missing_not_added': [k for k, v in inst['donor_and_missing'].items() if v['kind'] == 'missing'],
    'added_data_directories': dinst['added_empty_directories'],
    'data_metadata_caveat': dinst['metadata_caveat'],
    'binary_hashes': {
        '/usr/libexec/containermanagerd': 'd1504cb3ec7ce6e9ae954db3c81b4ef56c14fb7187bc93c8d4bf3a645c835613',
        '/usr/libexec/containermanagerd_system': 'c93727d895b7196b906c5c9e9522b48e053a2933fa3f56e746a385d28461422e',
        '/System/Library/LaunchDaemons/com.apple.containermanagerd.plist': 'c3249c0f124a2c1a9de4511dc2beaedd0f5ee7cf1c80b25f1506c5ddb0d68ddf',
        '/System/Library/LaunchDaemons/com.apple.containermanagerd.system.plist': '48a5d66d4ab27c5c4e92a333a885be166defb5581eb1f5948c934244a3e51fbe'
    },
    'runtime_observation': {
        'before': 'A4.6 S0 l state=2 PID13, late_exits=8, 16 lsd userabort records; detailed stack identical to A4.4.',
        'after': 'A4.7 S0 l state=1 PID16 first=164.498s last=231.346s late_changes=1 late_exits=0; C0/V0 record zero lsd userabort text.',
        'caveat': 'The late kmsg snapshot is full (log_bytes 131073, exception_log_seen lost), so no-abort in text is supporting rather than conclusive. CM process IDs/jobs/registration were not directly sampled.'
    },
    'verdict': 'PARTIAL: dependency closure installed and the previous lsd abort loop was not reproduced; direct containermanagerd startup/service-registration and successful query result remain unproven.'
}
(D/'container-dependency.json').write_text(json.dumps(container_dependency, indent=2) + '\n')

session = {
    'schema': 'houji-a47-session-analysis-v1',
    'scope': 'usermanagerd/user-session evidence; applog=1 and ustacks=usermanagerd were appended to boot args',
    'boot_arg_tail': 'exception_log_max_pid=1000 ustacks=usermanagerd ustacks_at=160 ustacks_threads=1 ustacks_count=1 applog=1',
    'runtime': {
        'usermanagerd_s0': old['S0']['u'],
        'usermanagerd_w1': old['W1']['usermanagerd'],
        'usermanagerd_w2': old['W2']['usermanagerd'],
        'usermanagerd_c0': 'u0/0/0 early and late (no abort detail/saved/string)',
        'usermanagerd_abort_lines_early_late': [0, 0],
        'usersession_kb_stat': r0['uk'],
        'UserManagement_dir_stat': r0['ud'],
        'usersession_files_observed': False,
        'ustacks_evidence_frames': 0,
        'session_success_text_frames': 0
    },
    'kmsg_overflow': {
        'v0_early_log_bytes': v0['early'][0], 'v0_late_log_bytes': v0['late'][0],
        'early_exception_log_seen': v0['early'][5], 'late_exception_log_seen': v0['late'][5],
        'helper_read_buffer_bytes': 262144,
        'late_saturated_value': 131073,
        'note': 'proc_kmsgbuf returned an apparent full ring (128KiB+1). The original exception-marker line disappeared by the late capture, showing rollover. applog=1 likely added enough stderr to evict the earlier ustacks/session lines before the late snapshot. The helper captured only what remained; no QUS/QSS frame was sent.'
    },
    'findings': [
        'S0 u: state=1, PID9, first=73.341s, last=231.346s, span=158.005s, polls=79, early/late seen=9/79, changes=0, exits=0.',
        'W1 at153.358s and W2 at244.588s both show PID9 with waiting=2 while running=uninterruptible=other=0; this is a quiescent two-thread wait state, not a PC/stack identification.',
        'A4.6 already showed the usermanagerd SIGABRT disappeared after persona.kb. A4.7 replicated that: no userabort detail/str and alive through the last poll; X1 u is zero.',
        'Positive user-session evidence failed to reach host: no QUS/QSS frames, no USERMANAGERD SESSION SETUP DONE text, and usersession.kb/UserManagement remain absent at R0 (296.015s).',
        'Consequently: abort removal is confirmed again; actual session initialization/completion is NOT proven. S0 l proving a normal CFRunLoop path is not available, and W waiting counts are not a substitute.'
    ],
    'status': 'PARTIAL — original SIGABRT still absent and process alive >=158s, but no positive DONE/thread-stack or user-session file evidence; applog flood evicted the intended positive capture.',
    'next_minimal_probe_if_continued': 'Sample ustacks earlier (before 160s) into a dedicated small kmsg or disable applog; keep a session-only buffer and emit a compact usermanagerd main-thread PC immediately.'
}
(D/'session-analysis.json').write_text(json.dumps(session, indent=2) + '\n')

milestones = {
    'M0': 'PASS — final image/gate/preflight/root/audit PASS; single boot rc0; 6104/6104 requests paired; only boot/reboot/recovery commands.',
    'M1': 'PASS — md2_vfs=2, files_matched=84, mismatch=0, md2 requests/grants 6088/6088.',
    'M2': 'PASS — vfs=2, md3 completed 44/44, resource_read=11, md3_bytes=8423424, waits 6.',
    'M3': 'PASS — 23G90 static path/ENOENT condition from A4.6; persona.kb retained at 133B/0600.',
    'M4': 'PARTIAL — no usermanagerd abort again; no direct Loaded persona / return-value evidence in A4.7.',
    'M5': 'PARTIAL — usermanagerd PID9 alive 73.341–231.346s, no abort/exit; session completion still unproven (no usersession files or session DONE/thread-stack evidence).',
    'M6': 'NOT MET (partial progress) — previous lsd SIGABRT/exit loop not reproduced (state1, PID16, no exit after first seen); actual query success result and error domain/code/description both unproven.',
    'M7': 'PARTIAL — lsd alive at final poll (state1, PID16, last231.346s, late_exits0); no MachServices registration proof.',
    'M8': 'NOT MET — no LaunchServices DB/app registration evidence.',
    'M9': 'NOT MET — W1/W2 now delivered, but no full proof of SpringBoard wait release; SpringBoard/backboardd later absent in W2.',
    'M10': 'PARTIAL — W1/W2 delivered (waiting-state samples for SB/bbd/rbd/usermanagerd); W2 reports SB/bbd absent; W3 is on-um-exit only and not applicable because usermanagerd never exited.',
    'M11': 'NOT ACHIEVED — D1/D2 framebuffer opens/clients/attempts creates all zero.',
    'M12': 'NOT ACHIEVED — D1/D2 swaps/copies zero.',
    'M13': 'NOT ACHIEVED — no original iOS UI evidence.',
    'M14': 'PASS — Android automatically recovered boot_completed=1; supervisor sent only boot/reboot/recovery operations.'
}

analysis = {
    'schema': 'houji-a47-analysis-v1',
    'status': 'COMPLETE_WITH_LIMITATIONS',
    'image_sha256': image_sha,
    'image_bytes': pre['image_bytes'],
    'kernel': {'sha256': kernel_sha, 'commit': kernel_commit, 'run_id': kernel_run},
    'helper': helper,
    'hfs': hfs,
    'boot_args': pre['boot_args'],
    'timeline_s': timeline,
    'timeline_at': timeline_abs,
    'ack': {
        'requests': len(by), 'paired': len(by), 'unpaired': [], 'io_rows': len(ior), 'status_rows': len(st),
        'resource_acks': 32, 'stats_snapshots': len(stats), 'last_sample_ms': last['sample_ms'],
        'latency_ms': {'median': statistics.median(lat), 'p95': lat[int(.95*len(lat))-1], 'max': lat[-1]},
        'link_closed_s': sec(link['time_ns']), 'link_closed_error': link.get('error')
    },
    'last_snapshot': last,
    'frames': {'count': len(frames), 'errors': [], 'partial': None, 'texts': texts, 'order': frame_order},
    'c0': {'raw': c0, 'E': [0, 0, 0, 0, 0, 0], 'L': [0, 0, 0, 0, 0, 0]},
    'v0': v0,
    'observer': {
        'F0': f0, 'X1_s': x1s, 'X1_u': frame('X1 u,'), 'B0': frame('B0 '),
        'D1': old['D1'], 'D2': old['D2'], 'Q5': q5, 'S0': old['S0'],
        'W1': old['W1'], 'W2': old['W2'], 'W3_present': False, 'W_limit_present': False,
        'MOUNT': 'PASS canonical', 'R0': r0
    },
    'lsd': lsd_query,
    'usermanagerd': session,
    'container_dependency': container_dependency,
    'regression_observation': {
        'a46_springboard': {'state': 1, 'pid': 9, 'late_changes': 0, 'late_exits': 0},
        'a47_springboard': old['S0']['s'],
        'w1_springboard_pid': old['W1']['SpringBoard']['pid'],
        'w1_backboardd_pid': old['W1']['backboardd']['pid'],
        'w2_springboard': old['W2']['SpringBoard'], 'w2_backboardd': old['W2']['backboardd'],
        'note': 'SpringBoard now shows late_changes=2, late_exits=2 and is absent along with backboardd in W2. D1/D2 are still identical all-zero FB open/swap/copy counts. This is an observed negative change versus A4.6; causality with the containermanagerd/Data additions is not established.'
    },
    'milestones': milestones,
    'limitations': [
        'Only one boot was made; no retry is authorized.',
        'The late kmsgbuf was saturated at 131073 bytes (and exception_log_seen turned 0), so absent text records are not exhaustive. This includes the intended ustacks/session capture.',
        'No successful container query output or error domain/code/description was observed; lsd alive/no-abort must not be reported as proven query success.',
        'Neither containermanagerd startup/registration nor a usermanagerd session-ready state was directly captured. causal attribution stays provisional.',
        'W3 was absent because it is the on-usermanagerd-exit W sample and usermanagerd did not exit; no W! limit occurred.',
        'SpringBoard/backboardd instability and no display surface activity remain.'
    ]
}
(D/'analysis.json').write_text(json.dumps(analysis, indent=2) + '\n')
print('A47_EVIDENCE_WRITTEN', len(frames), 'frames', len(by), 'requests', len(stats), 'ack_stats')
