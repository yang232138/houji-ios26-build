"""Offline port regression. No serial hardware or Android partition access."""
from pathlib import Path
import hashlib
import io
import json
import tempfile
import zlib
from threading import Event

from cdc_receiver import capture_thread, serial_capture
from gpt_archive import receive


class Replay(io.BytesIO):
    timeout = 0.1
    tick = 0
    is_open = True
    width = 8192

    @property
    def in_waiting(self):
        return min(self.width, len(self.getbuffer()) - self.tell())

    def read(self, n):
        if not self.in_waiting:
            self.tick += self.timeout
        if not self.is_open:
            raise OSError('gone')
        return super().read(n)


def extend(wire, size):
    """Fill to an exact byte boundary using nonce-bound diagnostics."""
    session = wire.split()[1]
    result = io.BytesIO(wire)
    result.seek(0, 2)
    seq = len(wire.splitlines())
    while result.tell() < size:
        head = b'U2 %s %d io ' % (session, seq)
        width = min(320, size - result.tell())
        if 0 < size - result.tell() - width < 50:
            width -= 50
        body = head + b'x' * (width - len(head) - 11)
        row = body + b' *%08x\n' % zlib.crc32(body)
        assert len(row) == width
        result.write(row)
        seq += 1
    return result.getvalue()


def fixture_bytes():
    """A CDC protocol fixture only. Its seven dummy pages are not a GPT backup."""
    raw = bytes(i % 251 for i in range(28672))
    lines = []

    def frame(msg):
        body = b'U2 00002468 %d ' % len(lines) + msg
        lines.append(body + b' *%08x\n' % zlib.crc32(body))

    for _ in range(26):
        frame(b'io dummy=1')
    frame(b'end status=pass')
    for copy in range(2):
        frame(b'gpt311 round=%d blocks=7 bytes=28672 pieces=224 sha256=' % copy
              + hashlib.sha256(raw).hexdigest().encode())
        for index in range(224):
            part = raw[128*index:128*(index+1)]
            frame(b'piece round=%d index=%d hex=' % (copy,index)+part.hex().encode())
        frame(b'sealed round=%d pieces=224' % copy)
    return b''.join(lines)


def run(fixture, actual=None):
    if not __debug__:
        raise RuntimeError('assertions required')
    log = {}
    nonce = int(fixture.split()[1], 16)
    expected = hashlib.sha256(receive(fixture, nonce)[0]).hexdigest()
    with tempfile.TemporaryDirectory() as tmp:
        def case(name, raw, status, *, width=8192, disconnect=False, **kw):
            port = Replay(raw)
            port.width = width
            if disconnect:
                class Broken(Replay):
                    def read(self, n):
                        if self.tell() == len(raw):
                            raise OSError('removed')
                        return super().read(n)
                port = Broken(raw)
            path = Path(tmp)/name
            session = int(raw.split()[1], 16)
            report = serial_capture(port, path, session, clock=lambda: port.tick, **kw)
            count = report['size']
            with path.open('rb') as saved:
                assert hashlib.file_digest(saved, 'sha256').hexdigest() == report['raw_sha256']
            assert report['raw_sha256'] == hashlib.sha256(raw[:count]).hexdigest()
            assert status == report['result'], (name, report)
            if status == 'complete':
                assert count == len(raw) and report['pair_sha256'] == expected
            log[name] = {k: report[k] for k in ('result','stop','error','size','frames','seals','pending')}
            return report

        ready, done, calls = Event(), Event(), []
        adapter = Replay(fixture)
        def reopen(*_):
            return adapter
        def log_event(name, **meta):
            calls.append(name)
        receipt = capture_thread(tmp, nonce, done, ready, log_event, lambda: [],
                                 reopen, None, None, clock=lambda: adapter.tick)
        assert ready.is_set() and adapter.dtr and receipt['result'] == 'complete'
        assert (Path(tmp)/'usb.bin').read_bytes() == fixture
        assert calls == ['cdc_open','capture_end']
        log['existing_port_thread'] = dict(result='complete', size=receipt['size'])
        case('complete', fixture, 'complete')
        case('single_byte', fixture, 'complete', width=1)
        case('partial64', fixture[:65536], 'truncated', disconnect=True)
        for limit in (65535,65536,65537):
            test = case('limit%d'%limit, fixture, 'truncated', limit=limit)
            assert test['size'] == limit and test['stop']=='limit'
        for n in (1,16):
            case('MiB%d'%n,extend(fixture,n<<20),'complete',receive_window=True)
        case('deadline',fixture[:65410],'timeout')
        case('exact_ceiling',fixture,'truncated',limit=len(fixture))
        case('bad_trailer',fixture+fixture,'invalid')
        case('noise',fixture+b'x'*385,'invalid')
        event = Event()
        event.set()
        case('operator',fixture,'cancelled',cancel=event)
        rows = fixture.splitlines(True)
        i = next(i for i,l in enumerate(rows) if b' piece ' in l)
        def resequence(seq):
            rebuilt = bytearray()
            for n,line in enumerate(seq):
                mark,token,_,msg = line.rpartition(b' *')[0].split(b' ',3)
                base = b'%s %s %d %s' % (mark,token,n,msg)
                rebuilt.extend(base+b' *%08x\n'%zlib.crc32(base))
            return bytes(rebuilt)
        case('missing',resequence(rows[:i]+rows[i+1:]),'invalid')
        case('duplicate',resequence(rows[:i+1]+rows[i:]),'invalid')
        wrong=rows.copy()
        p=wrong[i].index(b' hex=')+5
        wrong[i]=wrong[i][:p]+(b'f' if wrong[i][p]!=102 else b'0')+wrong[i][p+1:]
        case('crc',b''.join(wrong),'invalid')
        case('digest',resequence(wrong),'invalid')
        case('sequence',b''.join(rows[1:]),'invalid')
        case('unsealed',b''.join(rows[:i+20]),'truncated',disconnect=True)
        if actual:
            result = case('real_prefix',actual,'truncated',disconnect=True)
            assert result['size']==len(actual) and result['frames']==sum(bool(l) for l in actual.splitlines())
            assert result['pending']==len(actual.rsplit(b'\n',1)[1]) and not result['full_pair'] and not result['reconstructed']
    return log


if __name__ == '__main__':
    import sys
    if len(sys.argv)>3:
        raise SystemExit('cdc_test.py [complete-fixture [truncated-private-raw]]')
    args=[Path(x).read_bytes() for x in sys.argv[1:]]
    print(json.dumps(run(*(args or [fixture_bytes()])),indent=2))
