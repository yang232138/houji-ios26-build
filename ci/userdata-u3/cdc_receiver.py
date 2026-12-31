"""U3.1.2 host CDC input only. No boot, device command, replay repair or storage API."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import time
import zlib

from gpt_archive import receive

DEFAULT_LIMIT = 32 << 20
HARD_LIMIT = 512 << 20
READ_SIZE = 32768
MAX_FRAME = 383


class Decoder:
    """Bound GPT storage independently of the size of the diagnostic log."""

    def __init__(self, nonce):
        self.nonce = nonce
        self.pending = bytearray()
        self.pair = bytearray()
        self.frames = 0
        self.seals = 0
        self.digest = None
        self.error = None

    def frame(self, line):
        body, sep, crc = line.rpartition(b' *')
        if not sep or not re.fullmatch(rb'[a-f0-9]{8}', crc) or int(crc, 16) != zlib.crc32(body):
            raise ValueError('crc')
        session = b'U2 %08x %d ' % (self.nonce, self.frames)
        if not body.startswith(session):
            raise ValueError('sequence_or_nonce')
        msg = body[len(session):]
        if 27 <= self.frames < 479:
            copy, slot = divmod(self.frames - 27, 226)
            if slot == 0:
                if not msg.startswith(b'gpt311 round=%d ' % copy):
                    raise ValueError('manifest_order')
            elif slot < 225:
                prefix = b'piece round=%d index=%d hex=' % (copy, slot - 1)
                if not msg.startswith(prefix):
                    raise ValueError('piece_order')
            elif not msg.startswith(b'sealed '):
                raise ValueError('seal_missing')
        if self.seals == 2:
            if not msg.startswith((b'io ', b'power ', b'wake ', b'end ')):
                raise ValueError('unexpected_trailer')
        else:
            if len(self.pair) + len(line) + 1 > 262144:
                raise ValueError('protocol_budget')
            self.pair.extend(line + b'\n')
            if msg.startswith(b'sealed '):
                expected = b'sealed round=%d pieces=224' % self.seals
                if msg != expected:
                    raise ValueError('seal_order')
                self.seals += 1
                if self.seals == 2:
                    snapshot, _, _ = receive(bytes(self.pair), self.nonce)
                    self.digest = hashlib.sha256(snapshot).hexdigest()
                    self.pair.clear()
        self.frames += 1

    def feed(self, chunk):
        if self.error:
            return
        try:
            self.pending.extend(chunk)
            start = 0
            while True:
                stop = self.pending.find(b'\n', start)
                if stop < 0:
                    break
                if stop - start > MAX_FRAME:
                    raise ValueError('frame_length')
                if stop > start:
                    self.frame(bytes(self.pending[start:stop]))
                start = stop + 1
            del self.pending[:start]
            if len(self.pending) > MAX_FRAME:
                raise ValueError('frame_length')
        except ValueError as exc:
            self.error = str(exc)


def collect(port, output, nonce, *, limit=DEFAULT_LIMIT, seconds=55, cancel=None,
            clock=time.monotonic, quiet=0.25, receive_window=False):
    """Use a fresh binary file and an open finite-timeout serial port.

    Default: close after two validated seals and a trailing quiet interval.
    receive_window=True keeps logging diagnostics until the fixed deadline.
    Never promote a recovered backup to received bytes.
    """
    if not 0 < nonce < 2**32 or not 1 <= limit <= HARD_LIMIT:
        raise ValueError('nonce or byte ceiling')
    if not 0 < seconds <= 600 or not 0 < quiet <= seconds or output.tell():
        raise ValueError('invalid window or output')
    parser = Decoder(nonce)
    size = 0
    h = hashlib.sha256()
    start = clock()
    last = start
    deadline = start + seconds
    while True:
        now = clock()
        sealed = parser.digest and not parser.pending and not parser.error
        if cancel is not None and cancel.is_set():
            stop = 'cancelled'
            break
        if now >= deadline:
            stop = 'window' if sealed else 'timeout'
            break
        if size == limit:
            stop = 'limit'
            break
        if sealed and not receive_window and now - last >= quiet:
            stop = 'sealed'
            break
        try:
            count = min(max(1, port.in_waiting), READ_SIZE, limit - size)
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
        h.update(chunk)
        size += len(chunk)
        last = clock()
        parser.feed(chunk)
    output.flush()
    if isinstance(getattr(output, 'name', None), (str, bytes)):
        os.fsync(output.fileno())
    valid = bool(parser.digest and not parser.pending and not parser.error)
    result = ('invalid' if parser.error else 'complete' if valid and stop in
              ('sealed', 'window') else 'truncated' if stop in ('limit', 'disconnect') else stop)
    return dict(result=result, stop=stop, error=parser.error, size=size, limit=limit,
                frames=parser.frames, seals=parser.seals, pending=len(parser.pending),
                full_pair=valid, reconstructed=False, raw_sha256=h.hexdigest(),
                pair_sha256=parser.digest if valid else None)


def serial_capture(port, path, nonce, **options):
    """Attach to the existing host port. Keep the original raw bytes on every failure."""
    if port.timeout is None or not 0 < port.timeout <= 1:
        raise ValueError('serial read timeout must be in (0,1] seconds')
    with Path(path).open('xb', buffering=0) as raw:
        return collect(port, raw, nonce, **options)


def capture_thread(destination, nonce, stop, ready, record, ports, open_port, serial,
                   list_ports, clock=time.monotonic, limit=DEFAULT_LIMIT, seconds=55):
    """U3.1.1 thread replacement. The caller owns the port selector and boot policy."""
    try:
        if ports():
            raise RuntimeError('port present before readiness')
        with (Path(destination)/'usb.bin').open('xb', buffering=0) as raw:
            ready.set()
            with open_port('auto', serial, list_ports, clock()+103) as port:
                port.dtr = True
                record('cdc_open', dtr=True)
                if port.timeout is None or not 0 < port.timeout <= 1:
                    port.timeout = 0.2
                info = collect(port, raw, nonce, limit=limit, seconds=seconds,
                               cancel=stop, clock=clock)
        record('capture_end', bytes=info['size'], status=info['result'], stop=info['stop'])
        return info
    except Exception as exc:
        record('capture_stop', why=type(exc).__name__)
        raise


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('port')
    cli.add_argument('file', type=Path)
    cli.add_argument('--nonce', required=True, type=lambda s: int(s, 0))
    cli.add_argument('--limit', type=int, default=DEFAULT_LIMIT)
    cli.add_argument('--seconds', type=float, default=55)
    cli.add_argument('--receive-window', action='store_true')
    args = cli.parse_args()
    import serial
    with serial.Serial(args.port, timeout=0.2) as com:
        com.dtr = True
        receipt = serial_capture(com, args.file, args.nonce, seconds=args.seconds,
                                 limit=args.limit, receive_window=args.receive_window)
    print(json.dumps(receipt))
    raise SystemExit(0 if receipt['result'] == 'complete' else 1)
