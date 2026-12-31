#!/usr/bin/env python3
"""Independent verifier for the U3.7 private identity manifest.

This file does not import identity_manifest.py. It reparses the 7-page snapshot
from scratch and checks the manifest, expected identity, CRCs, SHA-256 digests,
GUIDs, boundaries, super_ext neighbor identity and arithmetic bounds.
"""
import hashlib
import json
import struct
import uuid
import zlib

BLOCK = 4096
ENTRIES = 64
ENTRY_SIZE = 128
HEADER = struct.Struct('<8sIIIIQQQQ16sQIII')
ENTRY = struct.Struct('<16s16sQQQ72s')


class VerifyError(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise VerifyError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False).encode('utf-8')


def _check_u64(value, name):
    require(isinstance(value, int) and not isinstance(value, bool) and
            0 <= value <= 0xffffffffffffffff, name)


def _parse(snapshot):
    require(isinstance(snapshot, (bytes, bytearray)) and len(snapshot) == 7 * BLOCK,
            'snapshot size')
    mbr = bytes(snapshot[:BLOCK])
    require(mbr[510:512] == b'\x55\xaa', 'PMBR signature')
    records = [mbr[446 + i * 16:462 + i * 16] for i in range(4)]
    protect = [r for r in records if r[4] == 0xee]
    require(len(protect) == 1 and protect[0][0] == 0 and
            all(not any(r) for r in records if r is not protect[0]), 'PMBR partitions')
    pmbr_start, pmbr_sectors = struct.unpack_from('<II', protect[0], 8)

    def header(raw, self_at, entries_at):
        (sig, revision, size, crc, reserved, self_lba, alternate, first, last,
         disk, entry_lba, count, width, arrays_crc) = HEADER.unpack_from(raw, 0)
        require((sig, revision, size, reserved) == (b'EFI PART', 0x10000, 92, 0),
                'GPT header signature')
        zeroed = bytearray(raw[:92])
        zeroed[16:20] = bytes(4)
        require(zlib.crc32(zeroed) & 0xffffffff == crc, 'GPT header CRC')
        require(self_lba == self_at and entry_lba == entries_at, 'GPT header LBA')
        require((count, width) == (ENTRIES, ENTRY_SIZE), 'GPT entry shape')
        require(any(disk), 'disk GUID')
        return {
            'lba': self_lba, 'alternate_lba': alternate,
            'header_crc': '%08x' % crc, 'header_sha256': sha(raw),
            'entries_lba': entry_lba, 'entries_crc': '%08x' % arrays_crc,
            'first_usable': first, 'last_usable': last,
            'disk_guid': str(uuid.UUID(bytes_le=disk)),
            'num_entries': count, 'entry_size': width,
        }

    ph = bytes(snapshot[BLOCK:2 * BLOCK])
    bh = bytes(snapshot[6 * BLOCK:7 * BLOCK])
    primary = header(ph, 1, 2)
    require(primary['alternate_lba'] < 0xffffffffffffffff, 'alternate overflow')
    n = primary['alternate_lba'] + 1
    require(n >= 68 and n * 4096 <= 0xffffffffffffffff, 'capacity overflow')
    backup = header(bh, n - 1, n - 5)
    require(backup['alternate_lba'] == 1, 'backup alternate')
    require(primary['first_usable'] == backup['first_usable'] == 6, 'first usable')
    require(primary['last_usable'] == backup['last_usable'] == n - 6, 'last usable')
    require(primary['disk_guid'] == backup['disk_guid'], 'disk GUID peer')
    require(primary['entries_crc'] == backup['entries_crc'], 'entries CRC peer')
    pe = bytes(snapshot[2 * BLOCK:4 * BLOCK])
    be = bytes(snapshot[4 * BLOCK:6 * BLOCK])
    require(pe == be, 'entry arrays')
    require(zlib.crc32(pe) & 0xffffffff == int(primary['entries_crc'], 16), 'entries CRC')
    require((pmbr_start, pmbr_sectors) == (1, n - 1), 'PMBR bounds')
    rows = []
    names = set()
    guids = set()
    vacant = []
    for i in range(ENTRIES):
        row = pe[i * ENTRY_SIZE:(i + 1) * ENTRY_SIZE]
        typ, guid, first, last, attrs, chars = ENTRY.unpack_from(row, 0)
        if not any(typ):
            require(not any(row), 'occupied inactive slot')
            vacant.append(i + 1)
            continue
        _check_u64(first, 'partition first LBA')
        _check_u64(last, 'partition last LBA')
        require(first <= last and first >= 6 and last <= n - 6, 'partition bounds')
        require(any(guid), 'partition GUID')
        name = chars.decode('utf-16le').rstrip('\x00')
        require(name and '\x00' not in name, 'partition name')
        require(name.casefold() not in names, 'duplicate partition name')
        require(guid not in guids, 'duplicate partition GUID')
        names.add(name.casefold())
        guids.add(guid)
        rows.append({'slot': i + 1, 'name': name,
                     'type_guid': str(uuid.UUID(bytes_le=typ)),
                     'unique_guid': str(uuid.UUID(bytes_le=guid)),
                     'first_lba': first, 'last_lba': last, 'attributes': attrs})
    ordered = sorted(rows, key=lambda x: x['first_lba'])
    for a, b in zip(ordered, ordered[1:]):
        require(a['last_lba'] < b['first_lba'], 'partition overlap')
    byname = {}
    for row in rows:
        byname.setdefault(row['name'], []).append(row)
    require(len(byname.get('userdata', [])) == 1 and
            len(byname.get('super_ext', [])) == 1, 'userdata/super_ext count')
    require(len(byname.get('unixnu', [])) <= 1, 'unixnu count')
    return {
        'mbr': mbr, 'pmbr_start': pmbr_start, 'pmbr_sectors': pmbr_sectors,
        'snapshot_sha256': sha(snapshot), 'pmbr_sha256': sha(mbr),
        'n': n, 'last_lba': n - 1, 'block_size': 4096,
        'capacity_bytes': n * 4096,
        'primary': primary, 'backup': backup,
        'primary_entries_sha256': sha(pe), 'backup_entries_sha256': sha(be),
        'partitions': rows, 'vacant_slots': vacant, 'by_name': byname,
        'userdata': byname['userdata'][0],
        'super_ext': byname['super_ext'][0],
        'unixnu': byname['unixnu'][0] if byname.get('unixnu') else None,
    }


def _check_partition_claim(manifest_entry, actual, name):
    require(isinstance(manifest_entry, dict), name + ' manifest shape')
    for key in ('slot', 'type_guid', 'unique_guid', 'first_lba', 'last_lba', 'attributes'):
        require(key in manifest_entry, name + ' manifest field ' + key)
        require(manifest_entry[key] == actual[key], name + ' manifest ' + key)
    require(manifest_entry.get('name') == actual['name'], name + ' manifest name')


def _check_expected_device(manifest, expected):
    for key in ('serial', 'product', 'model', 'slot'):
        require(key in expected['device'] and manifest['device'].get(key) == expected['device'][key],
                'device mismatch: ' + key)
    storage = expected['storage']
    require(storage.get('lun') == manifest['storage'].get('lun') == 0, 'LUN mismatch')
    require(storage.get('last_lba') == manifest['storage'].get('last_lba'), 'last LBA mismatch')
    require(storage.get('block_size') == manifest['storage'].get('block_size') == 4096,
            'block size mismatch')


def verify_manifest(snapshot, manifest, expected=None):
    require(isinstance(manifest, dict) and manifest.get('schema') == 'houji-u37-device-identity-v1',
            'manifest schema')
    require('integrity' in manifest, 'manifest integrity missing')
    require(sha(canonical({k: v for k, v in manifest.items() if k != 'integrity'})) ==
            manifest['integrity'], 'manifest integrity mismatch')
    actual = _parse(snapshot)
    g = manifest.get('gpt', {})
    for key in ('snapshot_bytes', 'snapshot_sha256', 'pmbr_sha256', 'pmbr_start_lba',
                'pmbr_sectors', 'disk_guid'):
        require(key in g, 'GPT manifest field ' + key)
    require(g['snapshot_bytes'] == len(snapshot) == 7 * BLOCK, 'snapshot size')
    require(g['snapshot_sha256'] == actual['snapshot_sha256'], 'snapshot digest')
    require(g['pmbr_sha256'] == actual['pmbr_sha256'], 'PMBR digest')
    require((g['pmbr_start_lba'], g['pmbr_sectors']) ==
            (actual['pmbr_start'], actual['pmbr_sectors']), 'PMBR manifest bounds')
    require(g['disk_guid'] == actual['primary']['disk_guid'], 'disk GUID')
    for side in ('primary', 'backup'):
        claim = g.get(side, {})
        real = actual[side]
        for key in ('lba', 'alternate_lba', 'header_crc', 'header_sha256',
                    'entries_lba', 'entries_crc', 'first_usable', 'last_usable',
                    'disk_guid', 'num_entries', 'entry_size'):
            require(key in claim and claim[key] == real[key], 'GPT ' + side + ' ' + key)
    require(g.get('primary_entries_sha256') == actual['primary_entries_sha256'] and
            g.get('backup_entries_sha256') == actual['backup_entries_sha256'],
            'entries digests')
    # The manifest's partition list must be exactly the snapshot's used entries.
    claims = g.get('partitions')
    require(isinstance(claims, list) and len(claims) == len(actual['partitions']),
            'partition count')
    for claim, real in zip(sorted(claims, key=lambda x: x.get('slot', 0)),
                            sorted(actual['partitions'], key=lambda x: x['slot'])):
        _check_partition_claim(claim, real, 'partition')
    require(g.get('vacant_slots') == actual['vacant_slots'], 'vacant slots')
    require(manifest.get('partitions', {}).get('userdata') == actual['userdata'] and
            manifest.get('partitions', {}).get('super_ext') == actual['super_ext'],
            'top-level partitions')
    claimed_unixnu = manifest.get('partitions', {}).get('unixnu')
    if actual['unixnu'] is None:
        require(claimed_unixnu is None, 'unexpected unixnu')
    else:
        require(claimed_unixnu == actual['unixnu'], 'unixnu identity')
    require(manifest.get('gpt', {}).get('entries_identical') is True, 'entry arrays marker')
    storage = manifest.get('storage', {})
    require(storage.get('lun') == 0, 'LUN')
    require(storage.get('last_lba') == actual['last_lba'], 'last LBA')
    require(storage.get('block_size') == actual['block_size'] == 4096, 'block size')
    require(storage.get('n_lba') == actual['n'], 'N LBA')
    require(storage.get('capacity_bytes') == actual['capacity_bytes'] and
            actual['capacity_bytes'] <= 0xffffffffffffffff, 'capacity/overflow')
    # Neighbor: userdata must be immediately followed by the expected next
    # identity; when a unixnu partition exists, its next must be super_ext.
    user = actual['userdata']
    super_ext = actual['super_ext']
    require(super_ext['last_lba'] == actual['primary']['last_usable'],
            'super_ext tail')
    successors = sorted(x for x in actual['partitions'] if x['first_lba'] > user['first_lba'])
    require(successors and successors[0]['name'] == 'super_ext', 'super_ext neighbor')
    require(user['last_lba'] + 1 == super_ext['first_lba'], 'userdata/super_ext adjacency')
    neighbor = manifest.get('neighbor', {})
    require(neighbor.get('next_partition') == 'super_ext' and
            neighbor.get('next_first_lba') == super_ext['first_lba'], 'nextFirst')
    require(neighbor.get('successor_after_userdata') == super_ext, 'successor identity')
    require(neighbor.get('successor_after_unixnu') is None, 'unexpected successor after unixnu')
    require(neighbor.get('super_ext_last_equals_last_usable') is True and
            neighbor.get('userdata_super_ext_adjacent') is True, 'neighbor boundaries')
    if expected is not None:
        _check_expected_device(manifest, expected)
        exp = expected
        for key in ('snapshot_sha256', 'pmbr_sha256', 'disk_guid',
                    'primary_header_sha256', 'primary_entries_sha256',
                    'backup_entries_sha256', 'backup_header_sha256',
                    'primary_header_crc', 'backup_header_crc', 'entries_crc'):
            require(key in exp['gpt'], 'expected GPT field ' + key)
        require(g['snapshot_sha256'] == exp['gpt']['snapshot_sha256'], 'expected snapshot digest')
        require(g['pmbr_sha256'] == exp['gpt']['pmbr_sha256'], 'expected PMBR digest')
        require(g['disk_guid'] == exp['gpt']['disk_guid'], 'expected disk GUID')
        require(g['primary']['header_sha256'] == exp['gpt']['primary_header_sha256'], 'expected primary header')
        require(g['primary_entries_sha256'] == exp['gpt']['primary_entries_sha256'], 'expected primary entries')
        require(g['backup']['header_sha256'] == exp['gpt']['backup_header_sha256'], 'expected backup header')
        require(actual['backup_entries_sha256'] == exp['gpt']['backup_entries_sha256'], 'expected backup entries')
        require(actual['primary']['header_crc'] == exp['gpt']['primary_header_crc'], 'expected primary CRC')
        require(actual['backup']['header_crc'] == exp['gpt']['backup_header_crc'], 'expected backup CRC')
        require(actual['primary']['entries_crc'] == exp['gpt']['entries_crc'] ==
                actual['backup']['entries_crc'], 'expected entries CRC')
        for name in ('userdata', 'super_ext'):
            _check_partition_claim(exp['partitions'][name], actual[name], 'expected ' + name)
        exp_unixnu = exp.get('partitions', {}).get('unixnu')
        if exp_unixnu is None:
            require(actual['unixnu'] is None, 'expected no unixnu')
        else:
            require(actual['unixnu'] is not None, 'expected unixnu missing')
            _check_partition_claim(exp_unixnu, actual['unixnu'], 'expected unixnu')
    return {
        'result': 'PASS', 'overall': 'PASS',
        'snapshot_sha256': actual['snapshot_sha256'],
        'last_lba': actual['last_lba'], 'block_size': actual['block_size'],
        'capacity_bytes': actual['capacity_bytes'],
        'disk_guid_present': True,
        'userdata': actual['userdata'], 'super_ext': actual['super_ext'],
        'unixnu': actual['unixnu'],
        'next_first_lba': super_ext['first_lba'],
        'super_ext_neighbor_verified': True,
        'manifest_integrity': manifest['integrity'],
    }


__all__ = ['VerifyError', 'verify_manifest']
