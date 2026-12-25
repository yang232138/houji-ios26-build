#!/usr/bin/env python3
"""Serve one pinned 23G90 HFSX image over a USB serial byte stream."""
import argparse
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time
import zlib


ROOT = Path(__file__).resolve().parent.parent
IMAGE = ROOT / 'outputs/houji-23g90-arm64e-dyld-cache-full.hfsx'
MANIFEST = ROOT / 'work/ufs-cache-full-hfsx-runtime/cache-chunks.json'
IMAGE_SHA256 = '641ef64301efb09d49139fb04473c025263b5266d1ed4c4e4f7defb2830c272b'
IMAGE_BYTES = 5_284_823_040
CHUNK_BYTES = 256 * 1024
FRAME = struct.Struct('<4sIQII')
OK, BAD_REQUEST, BAD_DATA = range(3)


def open_manifest():
    metadata = json.loads(MANIFEST.read_text())
    rows = metadata['chunks']
    if (metadata['donor_build'] != '23G90' or metadata['image_sha256'] != IMAGE_SHA256
            or metadata['volume_bytes'] != IMAGE_BYTES or metadata['chunk_bytes'] != CHUNK_BYTES
            or len(rows) != IMAGE_BYTES // CHUNK_BYTES):
        raise ValueError('Unexpected cache image manifest')
    digests = []
    for index, row in enumerate(rows):
        digest = bytes.fromhex(row['sha256'])
        if row['offset'] != index * CHUNK_BYTES or row['length'] != CHUNK_BYTES or len(digest) != 32:
            raise ValueError(f'Invalid manifest chunk {index}')
        digests.append(digest)
    return digests


def write_all(stream, data, deadline, trace=None):
    pending = memoryview(data)
    try:
        while pending:
            if time.monotonic() >= deadline:
                raise TimeoutError('Cache response deadline reached')
            count = stream.write(pending)
            if count is None or count <= 0 or count > len(pending):
                raise OSError('Short response write')
            pending = pending[count:]
    finally:
        if trace:
            print(f'HOUJI USB PC: {trace} serial_written={len(data) - len(pending)}/{len(data)} '
                  f'complete={int(not pending)}', flush=True)


def trace_status_frame(trace, event, request, offset, length):
    if trace is not None and offset % CHUNK_BYTES == 0 and 19968 <= offset // CHUNK_BYTES <= 20130:
        trace.write(json.dumps({'time_ns': time.monotonic_ns(), 'event': event, 'request': request,
                                'chunk': offset // CHUNK_BYTES, 'length': length}) + '\n')


def trace_io_frame(trace, event, request, offset, length):
    if (trace is not None and offset % CHUNK_BYTES == 0 and not 19968 <= offset // CHUNK_BYTES <= 20130):
        trace.write(json.dumps({'time_ns': time.monotonic_ns(), 'event': event, 'request': request,
                                'offset': offset, 'length': length}) + '\n')


def serve(source, digests, stream, deadline, status_trace=None, io_trace=None, report_out=None):
    """A HCR1 frame requests one aligned chunk. HCS1 echoes its ID and offset."""
    metadata = os.fstat(source.fileno())
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size != IMAGE_BYTES:
        raise ValueError('Unexpected cache image type or size')
    pending = bytearray()
    sent = None
    requests_seen = 0
    received = 0
    reported_idle = False
    status_active = False
    status_high = -1
    status_text = []
    report_active = False
    report_expected = None
    report_raw = None
    report_crc = None
    report_data = bytearray()
    report_bits = 0
    report_bitbuf = 0
    data_acks = 0
    while time.monotonic() < deadline:
        try:
            data = stream.read(FRAME.size - len(pending))
        except OSError:
            print(f'HOUJI USB PC: serial_rx error frame_bytes={len(pending)}/{FRAME.size} '
                  f'total_bytes={received}', flush=True)
            raise
        if not data:
            if requests_seen < 2 and (pending or not reported_idle):
                print(f'HOUJI USB PC: serial_rx idle frame_bytes={len(pending)}/{FRAME.size} '
                      f'total_bytes={received}', flush=True)
                reported_idle = True
            if not pending:
                continue
            raise OSError('Timed out reading a partial request')
        pending.extend(data)
        received += len(data)
        if requests_seen < 2:
            print(f'HOUJI USB PC: serial_rx bytes={len(data)} frame_bytes={len(pending)}/{FRAME.size} '
                  f'total_bytes={received}', flush=True)
        if time.monotonic() >= deadline:
            return
        if len(pending) != FRAME.size:
            continue
        magic, request, offset, length, reserved = FRAME.unpack(pending)
        pending.clear()
        if magic == b'HCA1':
            if (request, offset, length, reserved) != sent:
                raise ValueError('Cache verification acknowledgement does not match the last response')
            trace_status_frame(status_trace, 'verified_ack', request, offset, length)
            trace_io_frame(io_trace, 'verified_ack', request, offset, length)
            chunk = offset // CHUNK_BYTES
            if report_active and 20002 <= chunk <= 20130:
                if chunk == 20130:
                    complete = report_expected is not None and len(report_data) == report_expected
                    crc_ok = complete and report_crc is not None and (
                        zlib.crc32(report_data) & 0xffffffff) == report_crc
                    path = None
                    if report_out is not None:
                        report_out.write_bytes(report_data)
                        path = str(report_out)
                    elif status_trace is not None:
                        path = str(status_trace.with_name(
                            status_trace.name.replace('.status.jsonl', '.report.zlib')))
                        Path(path).write_bytes(report_data)
                    print(f'HOUJI USB PC: report_complete bytes={len(report_data)} '
                          f'expected={report_expected} crc_ok={int(crc_ok)} '
                          f'raw={report_raw} path={path}', flush=True)
                    report_active = False
                    report_expected = None
                    report_raw = None
                    report_crc = None
                    report_data = bytearray()
                    report_bits = 0
                    report_bitbuf = 0
                else:
                    report_bitbuf = (report_bitbuf << 7) | (chunk - 20002)
                    report_bits += 7
                    while report_bits >= 8:
                        report_bits -= 8
                        report_data.append((report_bitbuf >> report_bits) & 0xff)
            elif 19968 <= chunk <= 20001:
                # Reserved-chunk diagnostic stream written by the guest over
                # /dev/rmd2.  Two nibbles per character, bracketed by markers.
                if chunk == 20000:
                    status_active, status_high, status_text = True, -1, []
                elif chunk == 20001 and status_active:
                    message = ''.join(status_text)
                    print('HOUJI USB PC: status=' + message, flush=True)
                    status_active, status_high, status_text = False, -1, []
                    match = re.match(r'R1 comp=(\d+) raw=(\d+) crc=([0-9a-fA-F]+)', message)
                    if match:
                        report_active = True
                        report_expected = int(match.group(1))
                        report_raw = int(match.group(2))
                        report_crc = int(match.group(3), 16)
                        report_data = bytearray()
                        report_bits = 0
                        report_bitbuf = 0
                elif status_active and 19968 <= chunk < 19984:
                    status_high = chunk - 19968
                elif status_active and 19984 <= chunk < 20000 and status_high >= 0:
                    code = (status_high << 4) | (chunk - 19984)
                    status_text.append(chr(code) if 32 <= code < 127 else '?')
                    status_high = -1
                else:
                    status_active, status_high, status_text = False, -1, []
            else:
                data_acks += 1
                if data_acks <= 8 or data_acks % 128 == 0:
                    print(f'HOUJI USB PC: receiver_verified id={request} offset={offset} bytes={length} '
                          f'sha256={digests[chunk].hex()} count={data_acks}', flush=True)
            sent = None
            continue
        if magic != b'HCR1':
            print(f'HOUJI USB PC: invalid_magic={magic.hex()} total_bytes={received}', flush=True)
            raise ValueError('Invalid frame magic')
        trace_status_frame(status_trace, 'request', request, offset, length)
        trace_io_frame(io_trace, 'request', request, offset, length)
        requests_seen += 1
        trace = requests_seen <= 2
        if trace:
            print(f'HOUJI USB PC: request id={request} offset={offset} bytes={length}', flush=True)
        sent = None
        status = BAD_REQUEST
        payload = b''
        if (request and reserved == 0 and length == CHUNK_BYTES and offset % CHUNK_BYTES == 0
                and offset <= IMAGE_BYTES - CHUNK_BYTES):
            source.seek(offset)
            block = source.read(CHUNK_BYTES)
            if len(block) == CHUNK_BYTES and hashlib.sha256(block).digest() == digests[offset // CHUNK_BYTES]:
                status, payload = OK, block
            else:
                status = BAD_DATA
        if time.monotonic() >= deadline:
            return
        header_trace = f'HCS1 id={request} status={status}' if trace else None
        write_all(stream, FRAME.pack(b'HCS1', request, offset, len(payload), status), deadline, header_trace)
        if payload:
            data_trace = f'DATA id={request}' if trace else None
            write_all(stream, payload, deadline, data_trace)
            sent = (request, offset, length, 0)
        if status != OK:
            print(f'Cache read rejected request={request} offset={offset} status={status}', file=sys.stderr)


def open_serial_port(port, serial):
    stream = serial.Serial(port=None, baudrate=115200, timeout=0.25, write_timeout=3)
    stream.dtr = False
    stream.port = port
    stream.open()
    return stream


def open_cache_port(port, serial, list_ports, deadline):
    if port != 'auto':
        return open_serial_port(port, serial)

    print('Waiting for the houji USB CDC test device', file=sys.stderr, flush=True)
    last_error = None
    while time.monotonic() < deadline:
        matches = [item.device for item in list_ports.comports()
                   if (item.vid, item.pid, item.serial_number) == (0x1209, 1, 'HOUJIDBG001')]
        if len(matches) > 1:
            raise ValueError('Multiple matching houji USB CDC devices')
        if matches:
            selected = matches[0]
            try:
                return open_serial_port(selected, serial)
            except serial.SerialException as error:
                if str(error) != last_error:
                    last_error = str(error)
                    print(f'Waiting to open {selected}: {last_error}', file=sys.stderr, flush=True)
        time.sleep(0.25)
    if last_error:
        raise TimeoutError(f'houji USB CDC appeared but could not be opened: {last_error}')
    raise TimeoutError('houji USB CDC did not enumerate before the deadline')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('port', help='USB CDC serial port, for example COM8, or auto')
    parser.add_argument('--seconds', type=int, default=150, choices=range(1, 3601), metavar='1..3600')
    parser.add_argument('--status-trace', type=Path, help='Save reserved diagnostic request and verified ACK metadata as JSON Lines')
    parser.add_argument('--io-trace', type=Path, help='Save ordinary cache read request and verified ACK timings')
    parser.add_argument('--report-out', type=Path, help='Save the report transport payload to this path')
    args = parser.parse_args()

    try:
        import serial
        from serial.tools import list_ports
    except ImportError:
        parser.exit(1, 'The physical USB serial backend requires pyserial.\n')
    try:
        deadline = time.monotonic() + args.seconds
        digests = open_manifest()
        trace_context = args.status_trace.open('x', encoding='utf-8', buffering=1) if args.status_trace else nullcontext()
        io_context = args.io_trace.open('x', encoding='utf-8', buffering=1) if args.io_trace else nullcontext()
        with trace_context as status_trace, io_context as io_trace, IMAGE.open('rb') as source, open_cache_port(args.port, serial, list_ports, deadline) as stream:
            print(f'HOUJI USB PC: serial_open port={stream.port}', flush=True)
            # pySerial purges receive buffers while opening on Windows. Signal
            # the device to send its first request only after that purge.
            stream.dtr = True
            print('HOUJI USB PC: dtr_asserted=1', flush=True)
            serve(source, digests, stream, deadline, status_trace, io_trace, args.report_out)
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
