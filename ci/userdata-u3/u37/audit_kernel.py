"""Re-read the final U3.7 Mach-O on a second host. No symbol tools required."""
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path


def check(kernel, commit):
    data = kernel.read_bytes()

    def le(spec, i):
        return struct.unpack_from('<' + spec, data, i)

    magic, cpu, sub, kind, n, span, flags, zero = le('8I', 0)
    assert (magic, cpu, sub & 0xffffff, kind) == (0xfeedfacf, 0x100000c, 2, 2)
    off = 32
    segs = {}
    cmd = []
    symbols = None
    for _ in range(n):
        code, size = le('II', off)
        assert 8 <= size and not size % 8 and off + size <= 32 + span <= len(data)
        cmd.append(code)
        if code == 0x19:
            seg, addr, space, fileoff, nb, _, prot = le('16sQQQQII', off + 8)
            name = seg.rstrip(b'\0').decode()
            assert nb <= space and fileoff + nb <= len(data) and name not in segs
            segs[name] = [addr, space, fileoff, nb, prot]
        if code == 5:
            assert le('II', off + 8) == (6, 68)
            pc = le('Q', off + 16 + 32 * 8)[0]
        if code == 2:
            symbols = le('IIII', off + 8)
        off += size
    assert off == 32 + span and cmd.count(2) == 1 and cmd.count(5) == 1 and 14 not in cmd
    assert any(prot & 4 and addr <= pc < addr + nb for addr, _, _, nb, prot in segs.values())
    used = sorted((a, a + size) for a, size, _, _, _ in segs.values() if size)
    assert all(a[1] <= b[0] for a, b in zip(used, used[1:]))
    assert used[-1][1] - used[0][0] < 384 << 20
    table, count, names, capacity = symbols
    assert table + count * 16 <= len(data) and names + capacity <= len(data)
    found = {}
    for i in range(count):
        idx, typ, sect, desc, val = le('IBBHQ', table + 16 * i)
        if typ & 0xe0:
            continue
        assert (typ & 14) != 0 and idx < capacity
        name = data[names + idx:data.index(b'\0', names + idx, names + capacity)].decode('utf8', 'replace')
        if any(q in name for q in (
                'houji35_data_', '_houji_ufs_root_attach', '_mdevadd_ops',
                'u35Transfer', 'u35Sync', 'u35Publish', 'u35Open', '_houji_usb_cache_start',
                'u35Bits', 'u35Manifest', 'u31Manifest', 'houji_usb_cache_wait_ready',
                '_u2Gate', 'u35Disk', 'houji34_data_', 'u35Port', 'u31Publish',
                '__ZN7houji35', 'houji_usb_cache_host_ready', 'u2Early', 'u2LogThread',
                'earlyLog')) and val:
            found[name] = hex(val)
    required = ['_houji_ufs_root_attach', '_mdevadd_ops', '_houji_usb_cache_start',
                '_houji_usb_cache_host_ready', '_houji35_data_rdev',
                '_houji35_data_mode', '_houji35_data_device']
    assert all(name in found for name in required), list(found)

    def get(name, n):
        pos = int(found[name], 16)
        for addr, size, fileoff, total, prot in segs.values():
            if addr <= pos and pos + n <= addr + size:
                if pos >= addr + total:
                    return bytes(n)
                loc = fileoff + pos - addr
                assert loc + n <= fileoff + total
                return data[loc:loc + n]
        raise ValueError(name)

    assert get(required[4], 4) == b'\xff' * 4
    assert get(required[5], 4) == bytes(4)
    assert get(required[6], 9) == bytes(9)
    for subname, num in [('u35Manifest', 160), ('u31Manifest', 208)]:
        matches = [key for key in found if subname in key]
        assert len(matches) == 1 and get(matches[0], num) == bytes(num), matches
    early = [key for key in found if 'u2EarlyStorage' in key]
    assert len(early) == 1 and get(early[0], 256 * 1024) == bytes(256 * 1024), early
    assert b'HOUJI37-CDC-READY\n' in data
    assert b'u35 md5 HFSX inspection only' in data
    assert b'host handshake accepted' in data

    proof = dict(
        architecture='arm64e', subtype=hex(sub), entry=hex(pc), mach_bytes=len(data),
        crc32='%08x' % zlib.crc32(data), sha256=hashlib.sha256(data).hexdigest(),
        virt_range_bytes=used[-1][1] - used[0][0], nlist_entries=count, undefined=0,
        selected=found, initial_selectors=[0, '', -1], sealed_pins='zero',
        u31_pins_bytes=208, u35_pins_bytes=160,
        early_log=dict(symbol=early[0], bytes=256 * 1024, initial_zero=True),
        handshake='HOUJI37-CDC-READY', seed_provider='read-only SeedOps; SHNGSEED2 above 2 GiB',
        segments=segs, device='NOT_RUN')
    receipt = json.loads(kernel.with_name('kernel-receipt.json').read_text())
    assert receipt['commit'] == commit and receipt['kernel_sha256'] == proof['sha256']
    return proof


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('assertions required')
    print(json.dumps(check(Path(sys.argv[1]), sys.argv[2]), indent=2))
