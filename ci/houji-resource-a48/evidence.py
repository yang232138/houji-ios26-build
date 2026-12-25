#!/usr/bin/env python3
"""A4.8 evidence: a diagnostic-helper regression, reported without invention."""
from pathlib import Path
import json, statistics, hashlib, re

P = Path(__file__).resolve().parents[2]
D = P/'outputs/resource-a48'
W = P/'work/a48'
def load(p): return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def rows(p): return [json.loads(x) for x in Path(p).read_text(encoding='utf-8-sig').splitlines() if x.strip()]

tl = rows(D/'timeline.jsonl'); ev = rows(D/'events.jsonl'); ior = rows(D/'io.jsonl'); st = rows(D/'status.jsonl')
frames = load(D/'all-frames.json')
gate = load(D/'gate.json'); pre = load(W/'preflight.json'); meta = load(P/'outputs/resource-a48.json')
assert tl[0]['stage'] == 'armed' and tl[-1]['stage'] == 'android_recovered' and tl[-1]['boot_completed'] == 1
assert sum(x['stage'] == 'boot_result' for x in tl) == 1
t0 = next(x['time_ns'] for x in tl if x['stage'] == 'boot_result')
def sec(ns): return round((ns-t0)/1e9, 3)
assert frames['frames'] == [] and frames['errors'] == [] and frames['partial'] is None

by = {}
for x in ior + st:
    by.setdefault(x['request'], []).append(x)
bad = [k for k, v in by.items() if len(v) != 2 or v[0]['event'] != 'request' or v[1]['event'] != 'verified_ack']
assert not bad and sorted(by) == list(range(1, 4637))
for v in by.values():
    assert v[0]['length'] == v[1]['length'] == 262144
    if 'offset' in v[0]: assert v[0]['offset'] == v[1]['offset']
    if 'chunk' in v[0]: assert v[0]['chunk'] == v[1]['chunk']
lat = sorted((v[1]['time_ns']-v[0]['time_ns'])/1e6 for v in by.values())
stats = [x for x in ev if x.get('event') == 'ack_stats']
ra = [x for x in ev if x.get('event') == 'resource_ack']
assert len(stats) == 18 and len(ra) == 32 and [x['seq'] for x in ra] == list(range(1, 33))
last = stats[-1]
assert last['phase'] == 5 and last['registration_errno'] == 0 and last['resource_verified'] == 32
assert last['vfs'] == 2 and last['md2_vfs'] == 2 and last['queue_full'] == last['timeout'] == last['bad_response'] == 0
assert last['files_matched'] == 84 and last['mismatch'] == 0
link = next(x for x in ev if x.get('event') == 'link_closed')
assert not link['pending']

analysis = {
  'schema': 'houji-a48-analysis-v1',
  'result': 'INCOMPLETE_DIAGNOSTIC_HELPER_NO_STATUS_FRAMES',
  'conclusion': [
    'The single RAM-only boot succeeded (fastboot rc=0; Android auto-recovered with boot_completed=1).',
    'No status text frame was produced (0 frames; no 20000/20001 delimiters). The A4.7 run produced 19 frames over 69.8s.',
    'All captured ordinary requests are pair-complete, but transport observations stop at host 265.844s: the final io verified_ack is request 4636 and the final ack_stats is sample_ms=270148 at host 265.594s.',
    'The helper did not deliver Z0/Z1/Z2, W1/W2, D1/D2, U2, session or SpringBoard diagnostic content in this run. No positive deadline/ready claim follows.',
    'The only status-trace entries are the two early non-text 20016/20017 requests at 62.484s and 62.563s (as also seen at the start of A4.7); no later status/text activity reached the host.',
    'Root cause of this diagnostic stoppage is not confirmed without a recovered device log. The new report-entry bootstrap_look_up calls and the new append-buffer boundary path are code-level suspects; neither was observed directly. No second boot was permitted.'
  ],
  'test_scope': {
    'boot_count': 1, 'ram_only': True, 'duration_seconds': 300,
    'flash_or_erase': False, 'persistent_write': False, 'second_boot': False,
    'android_recovery': True
  },
  'timeline_seconds_after_boot_result': {x['stage']: sec(x['time_ns']) for x in tl},
  'pre_boot_id_hash': tl[0].get('pre_boot_id_hash'), 'post_boot_id_hash': tl[-1].get('post_boot_id_hash'),
  'image_sha256': gate['independent']['image_sha256'], 'image_bytes': (P/'outputs/resource-a48.img').stat().st_size,
  'preflight_result': pre['result'], 'gate_result': gate['result'],
  'boot_args': pre['boot_args'], 'kernel': pre['kernel'],
  'transfer': {
    'total_request_ids': len(by), 'request_range': [min(by), max(by)], 'request_pair_errors': bad,
    'io_lines': len(ior), 'io_pairs': sum(1 for x in ior if x['event']=='request'),
    'status_lines': len(st), 'status_request_ids': sorted({x['request'] for x in st}),
    'status_text_frames': 0, 'text_block_requests': 0,
    'all_pair_complete_until_stop': True,
    'first_io_host_s': sec(ior[0]['time_ns']), 'last_io_host_s': sec(ior[-1]['time_ns']),
    'last_io_request': ior[-1]['request'],
    'first_status_host_s': sec(st[0]['time_ns']), 'last_status_host_s': sec(st[-1]['time_ns']),
    'ack_stats_count': len(stats), 'resource_ack_count': len(ra),
    'last_ack_stats_host_s': sec(last['time_ns']), 'last_stats_seq': last['seq'], 'last_sample_ms': last['sample_ms'],
    'last_ack_stats': last,
    'link_closed_host_s': sec(link['time_ns']), 'link_closed_error': link.get('error'),
    'collector_rc': next(x['rc'] for x in tl if x['stage']=='collector_stopped'),
    'ack_latency_host_ms': {
      'median': round(statistics.median(lat), 3),
      'p95': round(lat[int(.95*len(lat))-1], 3), 'max': round(lat[-1], 3)
    },
  },
  'storage': {
    'last_snapshot_is_terminal': False,
    'md2_last': {k: last[k] for k in ['md2_requests','md2_grants','md2_completed','md2_depth','md2_failed','md2_queue_full','md2_timeouts','md2_waits','md2_wait_us','md2_peak','md2_bytes','md2_rejected','md2_pressure','md2_first_read_ms']},
    'md3_last': {k: last[k] for k in ['md3_requests','md3_grants','md3_completed','md3_depth','md3_failed','md3_queue_full','md3_timeouts','md3_waits','md3_wait_us','md3_peak','md3_bytes','md3_rejected','md3_first_read_ms']},
    'resource_read': last['resource_read'], 'files_matched': last['files_matched'], 'mismatch': last['mismatch'],
    'queue_full': last['queue_full'], 'timeout': last['timeout'], 'bad_response': last['bad_response'],
    'observation': 'Storage pair accounting remained healthy through the last received snapshot. The run stopped receiving data before the 300s window finished, so this is not a full-window terminal snapshot.'
  },
  'new_diagnostic_channels': {
    'Z0': None, 'Z1': None, 'Z2': None, 'W1': None, 'W2': None, 'W3': None,
    'D1': None, 'D2': None, 'U2': None, 'QSS': None, 'QUS': None, 'QSBX': None,
    'reason': 'No status text frame reached the host.'
  },
  'a47_reference_only': {
    'frames': 19, 'first_frame_s': 226.906, 'last_frame_s': 296.75,
    'springboard_first_exit': {'pid': 10, 'exit_ms': 222664, 'wait_status_hex': '86000000', 'signal': 6,
                               'signal_name': 'SIGABRT', 'source': 'A4.7 X1 s'},
    'springboard_late': {'late_changes': 2, 'late_exits': 2, 'final_pid': 28, 'last_seen_ms': 231346},
    'lsd_state': 'state=1 pid=16, alive; no lsd abort observed',
    'usermanagerd_state': 'state=1 pid=9, late seen=79, exits=0',
    'note': 'Prior-round facts are reference only and are not evidence collected in A4.8.'
  }
}
(D/'analysis.json').write_text(json.dumps(analysis, indent=2)+'\n')

(D/'springboard-exit.json').write_text(json.dumps({
  'schema': 'houji-a48-springboard-exit-v1',
  'result': 'NO_A48_OBSERVATION',
  'a48_observation': {
    'status_text_frames': 0, 'last_io_host_s': sec(ior[-1]['time_ns']),
    'observed_exit_events': None, 'observed_stack': None, 'root_cause': 'unknown',
    'note': 'The A4.8 helper never delivered its Z0/Z1/Z2/SpringBoard diagnostic records. This is not evidence that SpringBoard stayed alive or exited.'
  },
  'last_known_a47_reference_only': {
    'first_exit': {'pid': 10, 'exit_ms': 222664, 'wait_status_hex': '86000000', 'signal': 6, 'signal_name': 'SIGABRT',
                   'source': 'A4.7 X1 s,10,222658,222664,86000000,6; F0 pid=10 attempts=2 trace.count=0 changes=1 exits=1'},
    'later': {'s0_late_changes': 2, 's0_late_exits': 2, 'final_pid': 28, 'last_seen_ms': 231346,
              'W2_at_ms_244588': 'SpringBoard absent; backboardd absent'},
    'known_but_not_root_cause': 'A4.7 fd_parse did not parse "userabort: SpringBoard[pid]"; the diagnostic stack/abort reason was not retained. A4.8 attempted to fix this but never reached the status channel.'
  },
  'a48_design_attempt': {
    'kernel': 'user_abort_trace detail allowlist extended to SpringBoard/backboardd/runningboardd/containermanagerd(+system), up to 2 events/service, added fp and saved-state x21-x24/raw/heap (existing)',
    'helper': 'poll kmsg ~1s and persist SpringBoard abort/detail/saved/gregs/raw/heap/str/context before the next overwrite; emit compact Z2 and later QSBX',
    'not_observed': ['Z2', 'QSBX', 'U2', 'QSS']
  },
  'milestone_M10': 'NOT_ADVANCED_IN_A48'
}, indent=2)+'\n')

session = {
  'schema': 'houji-a48-session-analysis-v1',
  'scope': 'A4.8 usermanagerd/user-session / ustacks2 evidence',
  'boot_arg_tail': pre['boot_args'].split('exception_log_max_pid=1000 ')[-1],
  'a48_observation': {
    'status_text_frames': 0, 'Z0_services': None, 'U2_ustacks_summary': None, 'QSS_session_text': None,
    'W1': None, 'W2': None, 'W3': None,
    'result': 'NO_NEW_SESSION_EVIDENCE',
    'note': 'Helper stalled before any A4.8 diagnostic text was emitted; cannot claim a usermanagerd main-loop/session state from this run.'
  },
  'a47_reference_only': {
    'usermanagerd_s0': {'state': 1, 'pid': 9, 'first_ms': 73341, 'last_ms': 231346, 'span_ms': 158005,
                        'polls': 79, 'late_changes': 0, 'late_exits': 0},
    'W1': {'host_s': 265.765, 'ms': 153358, 'pid': 9, 'waiting': 2},
    'W2': {'host_s': 273.078, 'ms': 244588, 'pid': 9, 'waiting': 2},
    'session_positive': None, 'ustacks_delivered': False,
    'prior_kmsg': 'late log_bytes=131073, exception_log_seen 1->0, early ustacks/session evicted'
  },
  'attempted_improvements': [
    'poll proc_kmsgbuf about once per second and retain deduplicated ustacks/session lines in persistent buffers',
    'ustacks_at=180, ustacks2=lsd via patched kernel overlay',
    'bootstrap_look_up probe for com.apple.mobile.usermanagerd.xpc and CM/lsd services',
    'Z0 compact service state / U2 thread summary / QSS session text intended after W'
  ],
  'limitations': ['No status frame was received. Therefore even the new probe results are unavailable.'],
  'status': 'BLOCKED_BY_DIAGNOSTIC_HELPER_STOPPAGE'
}
(D/'session-analysis.json').write_text(json.dumps(session, indent=2)+'\n')

lsd = {
  'schema': 'houji-a48-lsd-query-v1',
  'result': 'NOT_OBSERVED_A48_DIAGNOSTIC_STOPPAGE',
  'a48_observation': {'status_text_frames': 0, 'Z0_lsd_state': None, 'U2_lsd_thread': None,
                      'bootstrap_look_up_results': None, 'recorded_lsd_abort': None},
  'a48_limitations': [
    'ustacks2=lsd and MachServices lookup were intended, but no status frame reached the host.',
    'Cannot assert lsd alive, querying, or initialization from this run.',
    'The absence of an observed lsd abort in A4.8 is not evidence because no diagnostics arrived at all.'
  ],
  'a47_reference_only': {
    'result': 'NO_ABORT_OBSERVED__SUCCESS_NOT_DIRECTLY_PROVEN',
    's0_l': {'state': 1, 'pid': 16, 'first_ms': 164498, 'last_ms': 231346, 'span_ms': 66848,
             'late_seen': 69, 'late_changes': 1, 'late_exits': 0},
    'lsd_abort_records': 0, 'query_success': None, 'query_failure_reason': None,
    'note': 'A4.7 no-abort was not a successful query proof.'
  },
  'milestone_M6_M7_M8': 'NO_NEW_EVIDENCE_IN_A48'
}
(D/'lsd-query.json').write_text(json.dumps(lsd, indent=2)+'\n')

a47cd = load(P/'outputs/resource-a47/container-dependency.json')
a47cd.pop('runtime_observation', None)
a47cd['schema'] = 'houji-a48-container-dependency-v1'
a47cd['provenance'] = 'Same System/Data closure bytes as A4.7; only diagnostic helper/kernel/report changed in A4.8.'
a47cd['a48_runtime_observation'] = {
  'status_text_frames': 0, 'containermanagerd_pid': None, 'bootstrap_look_up': None,
  'result': 'NOT_OBSERVED_A48', 'note': 'Dependency closure unchanged, but this round did not deliver CM lifecycle/MachServices text.'
}
a47cd['a48_observation_verdict'] = 'Static closure unchanged; runtime observation not captured due to diagnostic-helper stoppage.'
(D/'container-dependency.json').write_text(json.dumps(a47cd, indent=2)+'\n')

print('A48_EVIDENCE_WRITTEN', len(stats), 'stats; last_io', sec(ior[-1]['time_ns']), 'frames', len(frames['frames']))
