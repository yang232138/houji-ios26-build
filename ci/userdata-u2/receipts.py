"""Verify CDC receipts from a single U2 boot. No host writes or disk-serving code."""
import argparse
import json
import re
import zlib
from pathlib import Path

PHASES = ['capacity10', 'primary', 'entries', 'backup', 'mirror', 'repeat']


def decode(raw, nonce):
    rows = []
    corrupt = 0
    for line in raw.splitlines():
        if not line.startswith(b'U2 '):
            continue
        body, sep, crc = line.rpartition(b' *')
        if (len(line) > 384 or not sep or not re.fullmatch(b'[0-9a-f]{8}', crc)
                or zlib.crc32(body) != int(crc, 16)):
            corrupt += 1
            continue
        prefix, token, seq, kind, *fields = body.decode('ascii').split()
        if prefix != 'U2' or token != '%08x' % nonce:
            raise ValueError('unexpected boot nonce')
        parsed = {}
        key = None
        for word in fields:
            if '=' in word:
                key, value = word.split('=', 1)
                if not key or key in parsed:
                    raise ValueError('invalid or repeated field')
                parsed[key] = value
            elif key == 'phase':
                # The native transport uses human-readable checkpoint names.
                parsed[key] += ' ' + word
            else:
                raise ValueError('unexpected field continuation')
        row = dict(fields=parsed, seq=int(seq), kind=kind)
        if rows and row['seq'] <= rows[-1]['seq']:
            raise ValueError('non-increasing sequence')
        rows.append(row)
    return rows, corrupt


def evaluate(raw, nonce):
    rows, corrupt = decode(raw, nonce)
    indexed = {r['seq']: r for r in rows}
    frames = [r['fields'] for r in rows if r['kind'] == 'end']
    result = dict(frames=len(rows), crc_failures=corrupt, complete=False, rows=rows,
                  status=frames[-1]['status'] if frames else 'missing-end')
    if corrupt or len(rows) < 16 or list(indexed)[:16] != list(range(16)):
        return result
    kinds = 'start controller io capacity io primary io io io gpt hash hash hash io hash end'
    if ' '.join(r['kind'] for r in rows[:16]) != kinds:
        return result
    q = [r['fields'] for r in rows[:16]]
    reads = [r['fields'] for r in rows[:16] if r['kind'] == 'io']
    if [x['phase'] for x in reads] != PHASES:
        return result
    if any(int(x[k], 16) for x in reads for k in ('err','ocs','scsi','protocol','residual','revoked')):
        return result
    if (q[0]['slot'] == q[0]['usb_slot'] or q[0]['bank'] == q[0]['usb_bank']
            or any(q[1][k] != '1' for k in ('ready','dma','observe'))):
        return result
    if (q[3] != dict(lun='0', last='61951999', block='4096') or q[5]['peer'] != q[3]['last']
            or q[5]['count'] != '64' or q[5]['width'] != '128' or q[9]['verified'] != '1'):
        return result
    digests = [q[i] for i in (10, 11, 12, 14)]
    if [(m['region'], int(m['bytes'])) for m in digests] != [
            ('both-tables',8192),('primary',4096),('backup',4096),('repeat',4096)]:
        return result
    if not all(re.fullmatch('[0-9a-f]{64}', m['sha256']) for m in digests):
        return result
    result['complete'] = (all(row['status'] == 'pass' for row in frames)
                          and digests[1]['sha256'] == digests[-1]['sha256'])
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('raw', type=Path)
    parser.add_argument('nonce', type=int)
    args = parser.parse_args()
    result = evaluate(args.raw.read_bytes(), args.nonce)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['complete'] else 1)

