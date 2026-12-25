#!/usr/bin/env python3
"""Decode the status-block text stream from the single A4.8 run."""
from pathlib import Path
import json

P = Path(__file__).resolve().parents[2]
D = P/'outputs/resource-a481'

def rows(p):
    return [json.loads(x) for x in Path(p).read_text(encoding='utf-8-sig').splitlines()]

tl = rows(D/'timeline.jsonl')
st_rows = rows(D/'status.jsonl')
assert tl[0]['stage'] == 'armed' and tl[-1]['stage'] == 'android_recovered'
assert sum(x['stage'] == 'boot_result' for x in tl) == 1
t0 = next(x['time_ns'] for x in tl if x['stage'] == 'boot_result')
def sec(ns): return round((ns-t0)/1e9, 4)

req = {}
for x in st_rows:
    if x['event'] == 'request':
        req[x['request']] = (x['chunk'], x['time_ns'], None)
    else:
        c, s, _ = req[x['request']]
        req[x['request']] = (c, s, x['time_ns'])
pairs = [(i, *v) for i, v in sorted(req.items()) if v[0] <= 20001]
frames = []; active = None; high = None; errors = []
for ri, c, s, e in pairs:
    if c == 20000:
        if active is not None:
            errors.append('interrupted'); frames.append(active)
        active = {'start_time_ns': s, 'request': ri, 'text': ''}; high = None
    elif active is None:
        errors.append('orphan %s' % ri)
    elif c == 20001 and high is None:
        active['end_time_ns'] = e; frames.append(active); active = None
    elif 19968 <= c < 19984 and high is None:
        high = (c-19968) << 4
    elif 19984 <= c < 20000 and high is not None:
        ch = high + c - 19984
        if 32 <= ch < 127:
            active['text'] += chr(ch)
        else:
            errors.append('badchar %d' % ch)
        high = None
    else:
        errors.append('invalid %s %s' % (ri, c)); high = None
if active is not None:
    errors.append('unterminated')
for f in frames:
    f['start_s'] = sec(f['start_time_ns'])
    f['end_s'] = sec(f['end_time_ns'])
    f['complete'] = True
partial = None
if active is not None:
    partial = {'request': active['request'], 'start_s': sec(active['start_time_ns']),
               'text': active['text']}
out = {'frames': frames, 'partial': partial, 'errors': errors,
       'total_status_requests': len(st_rows), 'text_block_requests': len(pairs)}
(D/'all-frames.json').write_text(json.dumps(out, indent=2)+'\n')
print('A48_FRAMES', len(frames), 'errors', errors, 'partial', bool(partial))
for f in frames:
    print('%9.3f %4d %s' % (f['start_s'], len(f['text']), f['text'][:170]))
