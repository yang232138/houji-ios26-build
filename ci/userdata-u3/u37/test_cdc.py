#!/usr/bin/env python3
"""Host tests of the U3.7 strict CDC receiver. Synthetic bytes only."""
import hashlib
import io
import json
import sys
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cdc_receiver37 as rx

MAX_FRAME = 383


def encode(nonce, serial, message):
    body = b'U2 %08x %d ' % (nonce, serial) + message
    return body + b' *%08x' % zlib.crc32(body)


def build():
    """Build a complete synthetic stream in the inherited U3.6 schema."""
    snapshot = bytes((i * 37 + 11) % 256 for i in range(28672))
    sha = hashlib.sha256(snapshot).hexdigest().encode()
    messages = []
    for serial in range(27):
        msg = b'end status=pass' if serial == 26 else b'boot step=%d' % serial
        messages.append(msg)
    for round_ in (0, 1):
        messages.append(b'gpt311 round=%d blocks=7 bytes=28672 pieces=224 sha256=%s'
                        % (round_, sha))
        for index in range(224):
            messages.append(b'piece round=%d index=%d hex=%s'
                            % (round_, index, snapshot[index * 128:(index + 1) * 128].hex().encode()))
        messages.append(b'sealed round=%d pieces=224' % round_)
    messages += [b'power copy=0', b'wake issued=1', b'io phase=tur err=0', b'end status=pass']
    nonce = 0x72E1A466
    return messages, snapshot, nonce


def frame_lines(messages, nonce):
    return [encode(nonce, serial, msg) for serial, msg in enumerate(messages)]


def stream_from(lines):
    return b''.join(b'\n' + line + b'\n' for line in lines)


def feed_chunks(receiver, data, sizes=(1, 2, 7, 13, 64, 257, 4096, 65536)):
    pos = 0
    i = 0
    while pos < len(data):
        n = sizes[i % len(sizes)]
        receiver.feed(data[pos:pos + n])
        pos += n
        i += 1
    return receiver


def expect_error(data, nonce, wanted=None):
    r = rx.EarlyReceiver(nonce)
    r.feed(data)
    assert r.error, r
    if wanted:
        assert r.error == wanted, (r.error, wanted)
    return r


def main():
    messages, snapshot, nonce = build()
    lines = frame_lines(messages, nonce)
    stream = stream_from(lines)
    expected = hashlib.sha256(snapshot).hexdigest()
    assert len(lines) == 483 and rx.HANDSHAKE == b'HOUJI37-CDC-READY\n'
    assert all(len(line) < 384 for line in lines)

    # 1. One feed: the leading LF is counted as preamble; everything else is strict.
    r = rx.EarlyReceiver(nonce)
    r.feed(stream)
    assert r.complete and r.synced and r.discarded == 1 and r.error is None
    assert r.decoder.frames == len(lines) and r.decoder.seals == 2
    assert r.decoder.pending == bytearray() and r.decoder.digest == expected

    # 2. Tiny and large chunk boundaries, including the frame-0 marker split.
    r = feed_chunks(rx.EarlyReceiver(nonce), stream)
    assert r.complete and r.decoder.frames == len(lines)
    assert r.decoder.digest == expected

    # 3. Non-U2 bytes before frame 0 are dropped; nothing after sync is dropped.
    preamble = b'boot noise\r\nsecond line\n'
    r = rx.EarlyReceiver(nonce)
    r.feed(preamble + stream)
    assert r.complete and r.synced and r.discarded == len(preamble) + 1

    # 4. Duplicate frame after sync must be rejected, never deduplicated.
    dup = stream_from(lines[:11] + [lines[10]] + lines[11:])
    r = expect_error(dup, nonce, 'sequence_or_nonce')
    assert r.decoder.frames == 11 and not r.complete

    # 5. Missing frame must be rejected.
    missing = stream_from(lines[:10] + lines[11:])
    expect_error(missing, nonce, 'sequence_or_nonce')

    # 6. CRC mismatch is rejected.
    bad_crc = list(lines)
    bad_crc[40] = bad_crc[40][:-1] + (b'0' if bad_crc[40][-1:] != b'0' else b'1')
    expect_error(stream_from(bad_crc), nonce, 'crc')

    # 7. Wrong nonce never synchronises; a huge non-U2 preamble is bounded.
    other = b'\n' + encode(nonce ^ 1, 0, b'boot step=0') + b'\n'
    r = rx.EarlyReceiver(nonce)
    r.feed(other)
    assert not r.synced and not r.complete and r.decoder.frames == 0
    assert r.error is None and r.discarded == 0
    r.feed(b'A' * (rx.MAX_PREAMBLE + 1))
    assert r.error == 'no_u2_sync' and not r.complete

    # 8. A reconnect that restarts at frame 0 must not reset a running parser.
    r = rx.EarlyReceiver(nonce)
    r.feed(stream_from(lines[:2]))
    assert r.synced and r.decoder.frames == 2 and not r.complete
    r.feed(stream)
    assert r.error == 'sequence_or_nonce' and r.decoder.frames == 2

    # 9. Truncation (complete frames or mid-line) is never reported complete.
    r = rx.EarlyReceiver(nonce)
    r.feed(stream_from(lines[:251]))
    assert r.synced and r.decoder.frames == 251 and r.decoder.seals == 0
    assert not r.complete and r.decoder.pending == bytearray()
    r.feed(lines[251][:20])
    assert not r.complete and len(r.decoder.pending) == 20

    # 10. collect(): writes the handshake once, retains bytes, and completes.
    class FakePort:
        def __init__(self, data, chunk=4096, short=False):
            self.data = data
            self.pos = 0
            self.chunk = chunk
            self.writes = []
            self.is_open = True
            self.timeout = 0.2
            self.dtr = False
            self.short = short

        @property
        def in_waiting(self):
            return min(self.chunk, len(self.data) - self.pos)

        def read(self, n):
            take = min(n, self.in_waiting)
            b = self.data[self.pos:self.pos + take]
            self.pos += take
            return b

        def write(self, b):
            self.writes.append(bytes(b))
            return len(b) - (1 if self.short else 0)

        def flush(self):
            pass

    class Clock:
        def __init__(self):
            self.t = 0.0

        def __call__(self):
            self.t += 0.001
            return self.t

    port = FakePort(stream)
    out = io.BytesIO()
    info = rx.collect(port, out, nonce, seconds=2, clock=Clock())
    assert info['result'] == 'complete' and info['stop'] == 'window', info
    assert info['frames'] == len(lines) and info['seals'] == 2 and info['pending'] == 0
    assert info['size'] == len(stream) and info['full_pair'] is True
    assert info['pair_sha256'] == expected and info['raw_sha256'] == hashlib.sha256(stream).hexdigest()
    assert port.writes == [rx.HANDSHAKE] and out.getvalue() == stream
    assert info['handshake_sent'] is True and info['handshake_bytes'] == len(rx.HANDSHAKE)

    # 11. A short handshake write raises before any read is attempted.
    port = FakePort(stream, short=True)
    try:
        rx.collect(port, io.BytesIO(), nonce, seconds=1, clock=Clock())
    except OSError as exc:
        assert 'handshake' in str(exc)
    else:
        raise AssertionError('short handshake accepted')
    assert port.writes == [rx.HANDSHAKE] and port.pos == 0

    # 12. collect with a corrupted stream stops invalid and writes the handshake once.
    bad = stream_from(bad_crc)
    port = FakePort(bad)
    output = io.BytesIO()
    info = rx.collect(port, output, nonce, seconds=2, clock=Clock())
    assert info['result'] == 'invalid' and info['error'] == 'crc'
    assert port.writes == [rx.HANDSHAKE] and port.pos < len(bad)

    print(json.dumps({'result': 'PASS', 'synthetic_stream_bytes': len(stream),
                      'frames': len(lines), 'seals': 2,
                      'checks': ['complete', 'chunk_boundaries', 'preamble',
                                 'duplicate', 'missing', 'crc', 'nonce', 'preamble_bound',
                                 'reconnect_replay', 'truncation', 'collect_handshake',
                                 'short_handshake', 'collect_invalid']}, indent=2))


if __name__ == '__main__':
    main()
