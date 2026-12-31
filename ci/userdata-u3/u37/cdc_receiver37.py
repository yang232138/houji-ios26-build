#!/usr/bin/env python3
"""U3.7 host CDC receiver: explicit handshake and a strict early-frame stream.

The kernel only starts transmitting U2 frames after its CDC bulk OUT receives
HOUJI37-CDC-READY. The receiver drops non-U2 bytes only before the exact
nonce-0 frame header, then hands every byte to the existing strict Decoder.
It never resynchronises, repairs, or retries a frame after that point.
Host input only: no boot, device command, flash or storage operation.
"""
import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cdc_receiver import Decoder, DEFAULT_LIMIT, HARD_LIMIT, READ_SIZE

HANDSHAKE = b'HOUJI37-CDC-READY\n'
MAX_PREAMBLE = 64 * 1024


class EarlyReceiver:
    """Synchronise once on nonce-0 frame 0, then delegate strictly."""

    def __init__(self, nonce):
        if not 0 < nonce < 2 ** 32:
            raise ValueError('nonce out of range')
        self.nonce = nonce
        self.decoder = Decoder(nonce)
        self.marker = b'U2 %08x 0 ' % nonce
        self.pending = bytearray()
        self.synced = False
        self.discarded = 0
        self.error = None

    def feed(self, chunk):
        if self.error:
            return
        if self.synced:
            self.decoder.feed(chunk)
            if self.decoder.error:
                self.error = self.decoder.error
            return
        try:
            self.pending.extend(chunk)
            pos = self.pending.find(self.marker)
            while pos > 0 and self.pending[pos - 1:pos] != b'\n':
                pos = self.pending.find(self.marker, pos + 1)
            if pos < 0:
                if len(self.pending) > MAX_PREAMBLE:
                    self.error = 'no_u2_sync'
                    self.pending.clear()
                return
            self.discarded += pos
            tail = bytes(self.pending[pos:])
            self.pending.clear()
            self.synced = True
            self.decoder.feed(tail)
            if self.decoder.error:
                self.error = self.decoder.error
        except ValueError as exc:
            self.error = str(exc)

    @property
    def complete(self):
        return bool(not self.error and self.synced and self.decoder.digest and
                    not self.decoder.pending and not self.decoder.error)


def collect(port, output, nonce, *, limit=DEFAULT_LIMIT, seconds=60, cancel=None,
            clock=time.monotonic, quiet=0.25, receive_window=True,
            handshake=HANDSHAKE):
    """Write the fixed handshake once, then read strictly until the deadline.

    ``output`` must be a fresh binary file; every received byte is retained.
    The caller owns an already-open port. No reconnect or re-handshake occurs.
    """
    if handshake != HANDSHAKE:
        raise ValueError('fixed handshake required')
    if not 1 <= limit <= HARD_LIMIT or not 0 < seconds <= 600:
        raise ValueError('invalid byte limit or window')
    if not 0 < quiet <= seconds or output.tell():
        raise ValueError('invalid quiet interval or output')
    try:
        written = port.write(handshake)
    except Exception as exc:
        raise OSError('handshake write failed: %s' % exc) from exc
    if written != len(handshake):
        raise OSError('short handshake write')
    parser = EarlyReceiver(nonce)
    size = 0
    raw_digest = hashlib.sha256()
    start = clock()
    last = start
    deadline = start + seconds
    stop = None
    while True:
        now = clock()
        complete = parser.complete
        if cancel is not None and cancel.is_set():
            stop = 'cancelled'
            break
        if now >= deadline:
            stop = 'window' if complete else 'timeout'
            break
        if size == limit:
            stop = 'limit'
            break
        if complete and not receive_window and now - last >= quiet:
            stop = 'sealed'
            break
        try:
            available = max(1, port.in_waiting)
            count = min(available, READ_SIZE, limit - size)
            chunk = port.read(count)
            if not chunk:
                if not port.is_open:
                    stop = 'disconnect'
                    break
                continue
        except KeyboardInterrupt:
            stop = 'cancelled'
            break
        except (OSError, EOFError):
            stop = 'disconnect'
            break
        if len(chunk) > count or output.write(chunk) != len(chunk):
            raise OSError('capture write length')
        output.flush()
        raw_digest.update(chunk)
        size += len(chunk)
        last = clock()
        parser.feed(chunk)
        if parser.error or parser.decoder.error:
            stop = 'invalid'
            break
    output.flush()
    if isinstance(getattr(output, 'name', None), (str, bytes)):
        os.fsync(output.fileno())
    error = parser.error or parser.decoder.error
    valid = parser.complete
    if error:
        result = 'invalid'
    elif valid and stop in ('sealed', 'window'):
        result = 'complete'
    elif stop in ('limit', 'disconnect'):
        result = 'truncated'
    else:
        result = stop
    return dict(result=result, stop=stop, error=error, synced=parser.synced,
                discarded=parser.discarded, size=size, limit=limit,
                frames=parser.decoder.frames, seals=parser.decoder.seals,
                pending=len(parser.decoder.pending), full_pair=valid,
                pair_sha256=parser.decoder.digest if valid else None,
                raw_sha256=raw_digest.hexdigest(),
                handshake_sent=True, handshake_bytes=len(handshake))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('port')
    parser.add_argument('file', type=Path)
    parser.add_argument('--nonce', required=True, type=lambda s: int(s, 0))
    parser.add_argument('--limit', type=lambda s: int(s, 0), default=DEFAULT_LIMIT)
    parser.add_argument('--seconds', type=float, default=60)
    parser.add_argument('--quiet', type=float, default=0.25)
    parser.add_argument('--stop-after-seal', action='store_true')
    args = parser.parse_args()
    import serial
    with serial.Serial(args.port, timeout=0.2) as com:
        com.dtr = True
        with args.file.open('xb', buffering=0) as raw:
            receipt = collect(com, raw, args.nonce, limit=args.limit,
                              seconds=args.seconds, quiet=args.quiet,
                              receive_window=not args.stop_after_seal)
    print(json.dumps(receipt))
    raise SystemExit(0 if receipt['result'] == 'complete' else 1)


if __name__ == '__main__':
    main()
