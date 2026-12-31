#!/usr/bin/env python3
"""Synthetic rejection tests for the U3.7 identity generator/verifier.

No real device identifiers or real GPT bytes are present in this file.
"""
import copy
import hashlib
import json
import struct
import sys
import uuid
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import identity_manifest as gen
import verify_identity as ver

BLOCK = 4096
N = 61952000
HEADER = struct.Struct('<8sIIIIQQQQ16sQIII')
ENTRY = struct.Struct('<16s16sQQQ72s')
ZERO_GUID = '00000000-0000-4000-8000-000000000001'


def guid(text):
    return uuid.UUID(text).bytes_le


def make_header(self_lba, alternate, entries_lba, arrays_crc, disk, last_usable):
    raw = HEADER.pack(b'EFI PART', 0x10000, 92, 0, 0, self_lba, alternate,
                      6, last_usable, disk, entries_lba, 64, 128, arrays_crc)
    crc = zlib.crc32(raw) & 0xffffffff
    raw = raw[:16] + struct.pack('<I', crc) + raw[20:]
    return raw + bytes(BLOCK - len(raw))


def entry(name, type_text, guid_text, first, last, attrs=0):
    chars = name.encode('utf-16le')
    chars += bytes(72 - len(chars))
    return ENTRY.pack(guid(type_text), guid(guid_text), first, last, attrs, chars)


def snapshot(n=N, disk=ZERO_GUID,
             user_type='00000000-0000-4000-8000-000000000010',
             user_guid='00000000-0000-4000-8000-000000000011',
             super_type='00000000-0000-4000-8000-000000000020',
             super_guid='00000000-0000-4000-8000-000000000021',
             user_first=2260480, user_last=61427706,
             super_first=61427707, super_last=61951994,
             include_super=True, super_slot=34, extra=None):
    rows = [bytes(128)] * 64
    rows[32] = entry('userdata', user_type, user_guid, user_first, user_last)
    if include_super:
        rows[super_slot - 1] = entry('super_ext', super_type, super_guid, super_first, super_last)
    for item in (extra or []):
        rows[item['slot'] - 1] = entry(item['name'], item['type'], item['guid'],
                                       item['first'], item['last'])
    arrays = b''.join(rows)
    crc = zlib.crc32(arrays) & 0xffffffff
    dg = guid(disk)
    ph = make_header(1, n - 1, 2, crc, dg, n - 6)
    bh = make_header(n - 1, 1, n - 5, crc, dg, n - 6)
    mbr = bytearray(BLOCK)
    mbr[446 + 4] = 0xee
    struct.pack_into('<II', mbr, 446 + 8, 1, n - 1)
    mbr[510:512] = b'\x55\xaa'
    return bytes(mbr) + ph + arrays + arrays + bh


def expected_for(raw):
    actual = gen._observed(raw)
    def part(row):
        return {k: row[k] for k in ('slot', 'name', 'type_guid', 'unique_guid',
                                    'first_lba', 'last_lba', 'attributes')}
    return {
        'device': {'serial': 'SYNTHETIC-SERIAL', 'product': 'houji',
                   'model': 'SYNTHETIC-MODEL', 'slot': '_a'},
        'storage': {'lun': 0, 'last_lba': actual['last_lba'], 'block_size': 4096},
        'gpt': {
            'snapshot_sha256': actual['snapshot_sha256'],
            'pmbr_sha256': actual['pmbr_sha256'],
            'disk_guid': actual['disk_guid'],
            'primary_header_sha256': actual['primary']['header_sha256'],
            'primary_entries_sha256': actual['primary_entries_sha256'],
            'backup_entries_sha256': actual['backup_entries_sha256'],
            'backup_header_sha256': actual['backup']['header_sha256'],
            'primary_header_crc': actual['primary']['header_crc'],
            'backup_header_crc': actual['backup']['header_crc'],
            'entries_crc': actual['primary']['entries_crc'],
        },
        'partitions': {
            'userdata': part(actual['userdata']),
            'super_ext': part(actual['super_ext']),
            'unixnu': None if actual['unixnu'] is None else part(actual['unixnu']),
        },
    }


def expect_reject(fn):
    try:
        fn()
    except (gen.IdentityError, ver.VerifyError, struct.error) as exc:
        assert str(exc), 'empty rejection reason'
        return True
    raise AssertionError('expected rejection')


def main():
    raw = snapshot()
    exp = expected_for(raw)
    observed = {'device': dict(exp['device']), 'storage': dict(exp['storage']),
                'provenance': {'test': 'synthetic U3.7 identity tests'}}
    manifest = gen.build_manifest(raw, exp, observed)
    result = ver.verify_manifest(raw, manifest, exp)
    assert result['result'] == 'PASS'
    assert manifest['neighbor']['next_first_lba'] == 61427707
    rejections = 0

    wrong = copy.deepcopy(observed); wrong['device']['serial'] = 'WRONG'
    assert expect_reject(lambda: gen.build_manifest(raw, exp, wrong)); rejections += 1
    wrong = copy.deepcopy(observed); wrong['storage']['lun'] = 1
    assert expect_reject(lambda: gen.build_manifest(raw, exp, wrong)); rejections += 1
    bad = copy.deepcopy(exp); bad['gpt']['disk_guid'] = '00000000-0000-4000-8000-000000000099'
    assert expect_reject(lambda: gen.build_manifest(raw, bad, observed)); rejections += 1
    bad = copy.deepcopy(exp); bad['partitions']['userdata']['unique_guid'] = '00000000-0000-4000-8000-000000000099'
    assert expect_reject(lambda: gen.build_manifest(raw, bad, observed)); rejections += 1
    bad = copy.deepcopy(exp); bad['partitions']['super_ext']['type_guid'] = '00000000-0000-4000-8000-000000000099'
    assert expect_reject(lambda: gen.build_manifest(raw, bad, observed)); rejections += 1
    bad = copy.deepcopy(exp); bad['partitions']['super_ext']['last_lba'] -= 1
    assert expect_reject(lambda: gen.build_manifest(raw, bad, observed)); rejections += 1
    bad = copy.deepcopy(exp); bad['gpt']['primary_entries_sha256'] = '0' * 64
    assert expect_reject(lambda: gen.build_manifest(raw, bad, observed)); rejections += 1
    changed = snapshot(super_last=61951993)
    assert expect_reject(lambda: gen.build_manifest(changed, exp, observed)); rejections += 1

    # Explicit neighbor identity: an extra partition between userdata and
    # super_ext must be rejected even though both named partitions exist and
    # super_ext still ends at the last usable LBA.
    decoy = snapshot(super_slot=35, super_first=61427801,
                     extra=[{'slot': 34, 'name': 'decoy', 'first': 61427707,
                             'last': 61427800,
                             'type': '00000000-0000-4000-8000-000000000030',
                             'guid': '00000000-0000-4000-8000-000000000031'}])
    decoy_exp = expected_for(decoy)
    assert expect_reject(lambda: gen.build_manifest(decoy, decoy_exp, observed)); rejections += 1

    # alternate_lba = UINT64_MAX yields N=2^64 / capacity overflow.
    overflow = bytearray(snapshot())
    struct.pack_into('<Q', overflow, BLOCK + 32, 0xffffffffffffffff)
    struct.pack_into('<Q', overflow, BLOCK + 48, 0xfffffffffffffffa)
    zeroed = bytearray(overflow[BLOCK:BLOCK + 92]); zeroed[16:20] = bytes(4)
    struct.pack_into('<I', overflow, BLOCK + 16, zlib.crc32(zeroed) & 0xffffffff)
    assert expect_reject(lambda: gen._observed(bytes(overflow))); rejections += 1

    tampered = copy.deepcopy(manifest); tampered['storage']['last_lba'] = 1
    assert expect_reject(lambda: ver.verify_manifest(raw, tampered, exp)); rejections += 1
    tampered = copy.deepcopy(manifest); tampered['neighbor']['next_first_lba'] = 0
    tampered['integrity'] = hashlib.sha256(ver.canonical(
        {k: v for k, v in tampered.items() if k != 'integrity'})).hexdigest()
    assert expect_reject(lambda: ver.verify_manifest(raw, tampered, exp)); rejections += 1
    tampered = copy.deepcopy(manifest); tampered['storage']['capacity_bytes'] = 0xffffffffffffffff
    tampered['integrity'] = hashlib.sha256(ver.canonical(
        {k: v for k, v in tampered.items() if k != 'integrity'})).hexdigest()
    assert expect_reject(lambda: ver.verify_manifest(raw, tampered, exp)); rejections += 1
    bad_expected = copy.deepcopy(exp); bad_expected['device']['serial'] = 'WRONG'
    assert expect_reject(lambda: ver.verify_manifest(raw, manifest, bad_expected)); rejections += 1
    bad_expected = copy.deepcopy(exp); bad_expected['storage']['lun'] = 1
    assert expect_reject(lambda: ver.verify_manifest(raw, manifest, bad_expected)); rejections += 1
    # A different snapshot with the same manifest must fail every digest.
    assert expect_reject(lambda: ver.verify_manifest(snapshot(disk='00000000-0000-4000-8000-000000000099'),
                                                     manifest, exp)); rejections += 1

    print(json.dumps({'result': 'PASS', 'valid_manifest_verified': True,
                      'rejection_cases': rejections,
                      'note': 'synthetic fixtures only; no real GUIDs'}, indent=2))


if __name__ == '__main__':
    main()
