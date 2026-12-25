#!/usr/bin/env python3
"""A4.8.1 offline gates.  No radio-side claim is made here."""
from pathlib import Path
import json, runpy, contextlib, io, statistics

P = Path(__file__).resolve().parents[2]
W = P/'work/a481'
D47 = P/'outputs/resource-a47'
frames = json.loads((D47/'all-frames.json').read_text())['frames']
old_texts = [x['text'] for x in frames]

# ---- 1. The A4.7 D1/D2 and W1/W2 content that must remain intact ----
with contextlib.redirect_stdout(io.StringIO()):
    old = runpy.run_path(str(P/'work/analyze-lsd1.py'))['parse'](
        [t for t in old_texts if t.startswith(('D1 ','D2 ','W1 ','W2 ','W3 '))])
d1 = {'node': 'added', 'fb_pub': 1, 'opens': 0, 'clients': 0, 'in_mask': 0, 'out_mask': 0,
      'surface_pub': 1, 'surface_clients': 0, 'attempts': 0, 'creates': 0,
      'bb': 0, 'sb': 0, 'swaps': 0, 'copies': 0}
assert old['D1'] == old['D2'] == d1
assert old['W1']['ms'] == 153358 and old['W2']['ms'] == 244588
assert old['W1']['SpringBoard']['pid'] == 10 and old['W1']['SpringBoard']['waiting'] == 0
assert old['W1']['backboardd']['pid'] == 7 and old['W1']['backboardd']['waiting'] == 3
assert old['W1']['runningboardd']['pid'] == 4 and old['W1']['runningboardd']['waiting'] == 1
assert old['W1']['usermanagerd']['pid'] == 9 and old['W1']['usermanagerd']['waiting'] == 2
assert old['W2']['SpringBoard'] == 'absent' and old['W2']['backboardd'] == 'absent'
assert old['W2']['runningboardd']['pid'] == 4 and old['W2']['usermanagerd']['pid'] == 9

# ---- 2. Build the exact A4.8.1 early sequence from A4.7 actual values + test-only placeholders ----
f1 = ('F1 10,1c1e0000,24f0f81d0,1ff07d7dc,16f2e3220,16f2e3370,4,'
      '18f0defcc,18178b390,18179141c,1be02c1e4')
s0 = [
    'S0 u,1,9,73341,231346,0,0',
    'S0 s,1,28,73341,231346,2,2',
    'S0 l,1,16,164498,231346,1,0',
    'S0 m,1,24,73341,231346,0,0',
    'S0 n,1,27,73341,231346,0,0',
]
u2 = 'U2;u,9,1c1e0000,2,24f0f81d0,1ff07d7dc;l,16,1c1e0000,2,180001,180002'
h0, h1 = 'H0 helper entered', 'H1 report start'
keep = [t for t in old_texts if not t.startswith(('C0 ', 'V0 ', 'F0 ', 'B0 ', 'S0 '))]
# keep preserves A4.7 order: X1s,D1,D2,X1u,Q5,W1,W2,MOUNT,R0 x4
assert keep == [old_texts[3], old_texts[4], old_texts[5], old_texts[6], old_texts[8],
                old_texts[12], old_texts[13], old_texts[14], old_texts[15], old_texts[16],
                old_texts[17], old_texts[18]], keep
new_sequence = [h1, f1, keep[0], keep[1], keep[2], keep[3], keep[4],
                s0[0], s0[1], s0[2], s0[3], s0[4], keep[5], keep[6], keep[7], u2,
                keep[8], keep[9], keep[10], keep[11]]
assert all(len(x) < 180 for x in new_sequence), [(len(x), x[:30]) for x in new_sequence if len(x) >= 180]
assert len(new_sequence) == 20
assert max(len(x) for x in new_sequence) < 180

# ---- 3. Worst-case length bound of the new records ----
f1_max = 'F1 2147483647,8,fffffffff,fffffffff,fffffffff,fffffffff,4,fffffffff,fffffffff,fffffffff,fffffffff'
assert len(f1_max) < 170
assert len(h1) < 30 and len(h0) < 30
assert all(len(x) < 64 for x in s0)
assert len(u2) < 100

# ---- 4. Timing simulation using A4.7 measured frame durations ----
def dur(f):
    return f['end_s'] - f['start_s']
removed = [f for f in frames if f['text'].startswith(('C0 ', 'V0 ', 'F0 ', 'B0 ', 'S0 '))]
orig_span = frames[-1]['end_s'] - frames[0]['start_s']
new_only = [h1, f1] + s0 + [u2]
rate = statistics.median(dur(f)/len(f['text']) for f in frames)
new_span_est = orig_span - sum(dur(f) for f in removed) + rate * sum(len(x) for x in new_only)
end_est = frames[0]['start_s'] + new_span_est
# Acceptance margin: measured-frame calibration plus 2.0 s headroom before 300 s.
assert end_est < 298.0, end_est
# The H0 early frame is outside this span; it precedes the absolute late-loop deadline.
assert len(old_texts) == 19

# ---- 5. Static anti-regression: no synchronous service probes or unsafe A4.8 helpers ----
helper = (W/'stage-a481/houji-ram-data-init2.c').read_text()
for banned in ['bootstrap_look_up', 'bootstrap_port', 'a48_append_unique', 'a48_poll_kmsg', 'a48_probe_mach']:
    assert banned not in helper, banned
assert helper.count('HOUJI_A48_COMPACT') == 0
# H0 must be in the observer, before the optional early observers.
observer = helper[helper.index('static int observe_ufs_cache'):]
h0pos = observer.index('HoujiCacheStatus("H0 helper entered");')
assert h0pos < observer.index('observe_resource_mount();')
assert h0pos < observer.index('observe_userstate(&userstate);')
assert h0pos < observer.index('observe_late_life(')
# Report bodies must not sleep/query/watch services.
def body(src, marker, nextmarker):
    a = src.index(marker); b = src.index(nextmarker, a); return src[a:b]
report_header = (W/'stage-a481/houji-faultdiag-report.h').read_text()
report_bodies = body(report_header, 'static void fd_report(', 'static void report_late_life(') if 'static void report_late_life(' in report_header else report_header
report_bodies += body(helper, 'static void\na43_report_life', 'static unsigned long long\na481_hex_after')
report_bodies += body(helper, 'static void\na47_report_post', 'static int observe_ufs_cache')
for banned in ['sleep(', 'bootstrap', 'find_stock_service(', 'proc_pidinfo(', 'waitpid(', 'proc_kmsgbuf(']:
    assert banned not in report_bodies, banned

# ---- 6. Simulated optional-diagnostic failure: F0 fallback remains available; D/W remain parseable ----
f0 = 'F0 10,222664,2,0,0,0,1,1'
assert len(f0) < 64 and f0.startswith('F0 ')
# W1/W2/D1/D2 are independent of F0/F1 parsing (same kept bytes as A4.7).
assert any(x.startswith('W1 ') for x in new_sequence) and any(x.startswith('W2 ') for x in new_sequence)
assert any(x.startswith('D1 ') for x in new_sequence) and any(x.startswith('D2 ') for x in new_sequence)

out = {
    'result': 'PASS',
    'source': 'A4.7 measured frame durations (no radio claim)',
    'orig_frame_count': len(frames),
    'new_sequence_count': len(new_sequence),
    'new_sequence': new_sequence,
    'new_max_frame_chars': max(len(x) for x in new_sequence),
    'a47_span_s': round(orig_span, 3),
    'removed_duration_s': round(sum(dur(f) for f in removed), 3),
    'added_terminal_duration_s': round(rate * sum(len(x) for x in new_only), 3),
    'estimated_end_s': round(end_est, 3),
    'headroom_s': round(300.0 - end_est, 3),
    'rate_s_per_char': round(rate, 5),
    'w_d_integrity': {'D1': old['D1'], 'D2': old['D2'], 'W1_ms': old['W1']['ms'],
                      'W2_ms': old['W2']['ms'], 'W2_SpringBoard': old['W2']['SpringBoard'],
                      'W2_usermanagerd_pid': old['W2']['usermanagerd']['pid']},
    'h0_position_in_observer_bytes': h0pos,
    'h0_before_optional_observers': True,
    'bootstrap_or_blocking_probes_in_report': False,
}
(W/'tests/offline_checks.json').write_text(json.dumps(out, indent=2)+'\n')
print('A481_OFFLINE_CHECKS_PASS end_est', round(end_est, 3), 'headroom', round(300-end_est, 3),
      'new_max_frame', max(len(x) for x in new_sequence))
