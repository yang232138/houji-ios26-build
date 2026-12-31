#!/usr/bin/env python3
"""Generate a houji U3.7 device identity manifest from a 7-page GPT snapshot.

This module is deliberately independent of the kernel and of U3.6's
gpt_archive.py. It only accepts a complete 28,672-byte snapshot plus an
explicit expected identity (from the private U3.6 capture). Real identifiers
are never embedded here.
"""
import datetime
import hashlib
import json
import struct
import uuid
import zlib

BLOCK = 4096
ENTRY_SIZE = 128
NUM_ENTRIES = 64
SNAPSHOT_BYTES = 7 * BLOCK
HEADER = struct.Struct('<8sIIIIQQQQ16sQIII')
ENTRY = struct.Struct('<16s16sQQQ72s')


class IdentityError(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise IdentityError(reason)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False).encode('utf-8')


def _u64(value, name):
    require(isinstance(value, int) and not isinstance(value, bool) and
            0 <= value < (1 << 64), name)
    return value


def _guid(raw):
    require(len(raw) == 16 and any(raw), 'GUID')
    return str(uuid.UUID(bytes_le=raw))


def _header(raw, at, want_entries_lba):
    require(len(raw) == BLOCK, 'header size')
    (tag, revision, size, crc, reserved, self_lba, alternate_lba,
     first_usable, last_usable, disk, entries_lba, num_entries,
     entry_size, entries_crc) = HEADER.unpack_from(raw, 0)
    require(tag == b'EFI PART' and revision == 0x10000 and size == 92 and
            reserved == 0, 'GPT header signature/version/size')
    require(self_lba == at, 'GPT self LBA')
    first = bytearray(raw[:92])
    first[16:20] = bytes(4)
    require(zlib.crc32(first) & 0xffffffff == crc, 'GPT header CRC')
    require(num_entries == NUM_ENTRIES and entry_size == ENTRY_SIZE and
            entries_lba == want_entries_lba, 'GPT entry geometry')
    require(any(disk), 'disk GUID')
    require(alternate_lba != self_lba, 'alternate LBA')
    return {
        'lba': self_lba, 'alternate_lba': alternate_lba,
        'header_crc': '%08x' % crc, 'header_sha256': digest(raw),
        'entries_lba': entries_lba, 'entries_crc': '%08x' % entries_crc,
        'first_usable': first_usable, 'last_usable': last_usable,
        'disk_guid': _guid(disk), 'num_entries': num_entries,
        'entry_size': entry_size, 'raw_disk_guid': disk,
    }


def _partitions(entries):
    require(len(entries) == NUM_ENTRIES * ENTRY_SIZE, 'entries size')
    rows = []
    occupied = []
    vacant = []
    names = set()
    guids = set()
    for i in range(NUM_ENTRIES):
        row = entries[i * ENTRY_SIZE:(i + 1) * ENTRY_SIZE]
        type_raw, guid_raw, first, last, attrs, chars = ENTRY.unpack_from(row, 0)
        if not any(type_raw):
            require(not any(row), 'inactive slot contains metadata')
            vacant.append(i + 1)
            continue
        _u64(first, 'partition first LBA')
        _u64(last, 'partition last LBA')
        require(first <= last, 'partition bounds')
        require(any(guid_raw), 'partition unique GUID')
        name = chars.decode('utf-16le', 'strict').rstrip('\x00')
        require(name and '\x00' not in name, 'partition name')
        require(name.casefold() not in names, 'duplicate partition name')
        require(guid_raw not in guids, 'duplicate partition GUID')
        names.add(name.casefold())
        guids.add(guid_raw)
        row_value = {
            'slot': i + 1, 'name': name,
            'type_guid': _guid(type_raw), 'unique_guid': _guid(guid_raw),
            'first_lba': first, 'last_lba': last, 'attributes': attrs,
            '_type_raw': type_raw, '_guid_raw': guid_raw,
        }
        rows.append(row_value)
    for left, right in zip(sorted(rows, key=lambda x: x['first_lba']),
                           sorted(rows, key=lambda x: x['first_lba'])[1:]):
        require(left['last_lba'] < right['first_lba'], 'overlapping partitions')
    return rows, vacant


def _public(row):
    return {k: v for k, v in row.items() if not k.startswith('_')}


def _observed(snapshot):
    require(len(snapshot) == SNAPSHOT_BYTES, 'snapshot must be 7 x 4096 bytes')
    mbr = snapshot[:BLOCK]
    require(mbr[510:512] == b'\x55\xaa', 'PMBR signature')
    parts = [mbr[446 + i * 16:462 + i * 16] for i in range(4)]
    protect = [p for p in parts if p[4] == 0xee]
    require(len(protect) == 1 and protect[0][0] == 0 and
            all(not any(p) for p in parts if p is not protect[0]), 'PMBR')
    pmbr_start, pmbr_sectors = struct.unpack_from('<II', protect[0], 8)
    primary_header = snapshot[BLOCK:2 * BLOCK]
    backup_header = snapshot[6 * BLOCK:7 * BLOCK]
    primary = _header(primary_header, 1, 2)
    alternate = primary['alternate_lba']
    require(alternate < (1 << 64) - 1, 'alternate LBA overflow')
    n_lba = alternate + 1
    require(n_lba >= 68 and n_lba * 4096 <= (1 << 64) - 1,
            'capacity overflow')
    backup = _header(backup_header, n_lba - 1, n_lba - 5)
    require(backup['alternate_lba'] == 1, 'backup alternate LBA')
    require(backup['first_usable'] == 6 and
            backup['last_usable'] == n_lba - 6, 'backup usable LBA')
    require(primary['first_usable'] == 6 and
            primary['last_usable'] == n_lba - 6, 'primary usable LBA')
    require(primary['disk_guid'] == backup['disk_guid'], 'GPT peer disk GUID')
    require(primary['entries_crc'] == backup['entries_crc'], 'GPT peer entries CRC')
    require(primary['num_entries'] == backup['num_entries'] and
            primary['entry_size'] == backup['entry_size'], 'GPT peer entry geometry')
    primary_entries = snapshot[2 * BLOCK:4 * BLOCK]
    backup_entries = snapshot[4 * BLOCK:6 * BLOCK]
    require(primary_entries == backup_entries, 'GPT entry arrays differ')
    require(zlib.crc32(primary_entries) & 0xffffffff ==
            int(primary['entries_crc'], 16), 'GPT entry array CRC')
    require((pmbr_start, pmbr_sectors) == (1, n_lba - 1), 'PMBR bounds')
    rows, vacant = _partitions(primary_entries)
    require(all(x['first_lba'] >= 6 and x['last_lba'] <= n_lba - 6
                for x in rows), 'partition outside usable LBA')
    by_name = {}
    for row in rows:
        by_name.setdefault(row['name'], []).append(row)
    require(len(by_name.get('userdata', [])) == 1 and
            len(by_name.get('super_ext', [])) == 1, 'userdata/super_ext count')
    user = by_name['userdata'][0]
    super_ext = by_name['super_ext'][0]
    require(super_ext['last_lba'] == n_lba - 6, 'super_ext tail boundary')
    successors = sorted((x for x in rows if x['first_lba'] > user['first_lba']),
                        key=lambda x: x['first_lba'])
    require(successors, 'missing successor after userdata')
    first_next = successors[0]
    unixnu_rows = by_name.get('unixnu', [])
    require(len(unixnu_rows) <= 1, 'multiple unixnu entries')
    unixnu = unixnu_rows[0] if unixnu_rows else None
    # The next partition after userdata must be the expected next identity.
    return {
        'snapshot_sha256': digest(snapshot),
        'snapshot_bytes': len(snapshot),
        'pmbr_sha256': digest(mbr), 'pmbr_start_lba': pmbr_start,
        'pmbr_sectors': pmbr_sectors,
        'n_lba': n_lba, 'last_lba': n_lba - 1,
        'block_size': 4096, 'capacity_bytes': n_lba * 4096,
        'disk_guid': primary['disk_guid'],
        'primary': primary, 'backup': backup,
        'primary_entries_sha256': digest(primary_entries),
        'backup_entries_sha256': digest(backup_entries),
        'partitions': rows, 'vacant_slots': vacant,
        'by_name': by_name, 'userdata': user, 'super_ext': super_ext,
        'unixnu': unixnu, 'successor_after_userdata': first_next,
    }


def _expected_partition(expected, name):
    value = expected.get('partitions', {}).get(name)
    require(value is not None, 'expected partition missing: ' + name)
    return value


def _compare_partition(actual, expected, name):
    for key in ('slot', 'type_guid', 'unique_guid', 'first_lba', 'last_lba'):
        require(key in expected, 'expected partition field missing: ' + name + '.' + key)
        require(actual[key] == expected[key], name + '.' + key + ' differs')
    require(actual['name'] == expected.get('name', name), name + ' name differs')


def _compare_expected(actual, expected, observed):
    exp = expected
    req = _expected_partition
    for key in ('serial', 'product', 'model', 'slot'):
        require(key in exp['device'] and key in observed['device'], 'device field missing: ' + key)
        require(observed['device'][key] == exp['device'][key], 'device mismatch: ' + key)
    for key in ('lun', 'last_lba', 'block_size'):
        require(key in exp['storage'] and key in observed['storage'], 'storage field missing: ' + key)
        require(observed['storage'][key] == exp['storage'][key], 'storage mismatch: ' + key)
    require(exp['storage']['lun'] == 0, 'LUN must be 0')
    require(exp['storage']['last_lba'] == actual['last_lba'], 'last LBA mismatch')
    require(exp['storage']['block_size'] == actual['block_size'], 'block size mismatch')
    for key in ('snapshot_sha256', 'pmbr_sha256', 'disk_guid',
                'primary_header_sha256', 'primary_entries_sha256',
                'backup_entries_sha256', 'backup_header_sha256',
                'primary_header_crc', 'backup_header_crc', 'entries_crc'):
        require(key in exp['gpt'], 'expected GPT field missing: ' + key)
    require(actual['snapshot_sha256'] == exp['gpt']['snapshot_sha256'], 'snapshot digest mismatch')
    require(actual['pmbr_sha256'] == exp['gpt']['pmbr_sha256'], 'PMBR digest mismatch')
    require(actual['disk_guid'] == exp['gpt']['disk_guid'], 'disk GUID mismatch')
    require(actual['primary']['header_sha256'] == exp['gpt']['primary_header_sha256'], 'primary header digest mismatch')
    require(actual['primary_entries_sha256'] == exp['gpt']['primary_entries_sha256'], 'primary entries digest mismatch')
    require(actual['backup_entries_sha256'] == exp['gpt']['backup_entries_sha256'], 'backup entries digest mismatch')
    require(actual['backup']['header_sha256'] == exp['gpt']['backup_header_sha256'], 'backup header digest mismatch')
    require(actual['primary']['header_crc'] == exp['gpt']['primary_header_crc'], 'primary header CRC mismatch')
    require(actual['backup']['header_crc'] == exp['gpt']['backup_header_crc'], 'backup header CRC mismatch')
    require(actual['primary']['entries_crc'] == exp['gpt']['entries_crc'] and
            actual['backup']['entries_crc'] == exp['gpt']['entries_crc'], 'entries CRC mismatch')
    _compare_partition(actual['userdata'], req(exp, 'userdata'), 'userdata')
    _compare_partition(actual['super_ext'], req(exp, 'super_ext'), 'super_ext')
    expected_unixnu = exp.get('partitions', {}).get('unixnu')
    if expected_unixnu is None:
        require(actual['unixnu'] is None, 'unexpected unixnu partition')
    else:
        require(actual['unixnu'] is not None, 'missing expected unixnu partition')
        _compare_partition(actual['unixnu'], expected_unixnu, 'unixnu')


def _successor_checks(actual, expected):
    user = actual['userdata']
    super_ext = actual['super_ext']
    unixnu = actual['unixnu']
    exp_unixnu = expected.get('partitions', {}).get('unixnu')
    if exp_unixnu is None:
        require(unixnu is None, 'unexpected unixnu partition')
        next_part = actual['successor_after_userdata']
        require(next_part['name'] == 'super_ext', 'next partition after userdata is not super_ext')
        require(user['last_lba'] + 1 == super_ext['first_lba'], 'userdata/super_ext not adjacent')
        next_after_unixnu = None
        next_first = super_ext['first_lba']
    else:
        require(unixnu is not None, 'missing expected unixnu partition')
        require(user['last_lba'] + 1 == unixnu['first_lba'], 'userdata/unixnu not adjacent')
        successors = sorted(x for x in actual['partitions']
                            if x['first_lba'] > unixnu['first_lba'])
        require(successors and successors[0]['name'] == 'super_ext',
                'next partition after unixnu is not super_ext')
        next_after_unixnu = successors[0]
        require(super_ext['first_lba'] > unixnu['last_lba'], 'unixnu/super_ext overlap')
        next_first = super_ext['first_lba']
    require(super_ext['last_lba'] == actual['primary']['last_usable'],
            'super_ext last LBA differs from last usable LBA')
    return {
        'successor_after_userdata': _public(actual['successor_after_userdata']),
        'successor_after_unixnu': None if next_after_unixnu is None else _public(next_after_unixnu),
        'next_first_lba': next_first,
        'next_partition': 'super_ext',
        'super_ext_last_equals_last_usable': True,
        'userdata_super_ext_adjacent': actual['userdata']['last_lba'] + 1 == super_ext['first_lba'],
    }


def build_manifest(snapshot, expected, observed=None):
    """Return a private manifest only after all expected facts match the snapshot."""
    observed = dict(observed or {})
    observed.setdefault('device', expected.get('device'))
    observed.setdefault('storage', expected.get('storage'))
    require(observed['device'] is not None and observed['storage'] is not None,
            'observed device/storage missing')
    actual = _observed(snapshot)
    _compare_expected(actual, expected, observed)
    neighbor = _successor_checks(actual, expected)
    primary = {k: v for k, v in actual['primary'].items() if k != 'raw_disk_guid'}
    backup = {k: v for k, v in actual['backup'].items() if k != 'raw_disk_guid'}
    partitions = [_public(x) for x in actual['partitions']]
    manifest = {
        'schema': 'houji-u37-device-identity-v1',
        'generated_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'source': 'U3.6 real single RAM-only boot, complete two-round GPT capture; U3.7 independent parser',
        'device': dict(observed['device']),
        'storage': {
            'lun': expected['storage']['lun'], 'last_lba': actual['last_lba'],
            'block_size': actual['block_size'], 'n_lba': actual['n_lba'],
            'capacity_bytes': actual['capacity_bytes'],
        },
        'gpt': {
            'snapshot_bytes': actual['snapshot_bytes'],
            'snapshot_sha256': actual['snapshot_sha256'],
            'pmbr_sha256': actual['pmbr_sha256'],
            'pmbr_start_lba': actual['pmbr_start_lba'],
            'pmbr_sectors': actual['pmbr_sectors'],
            'disk_guid': actual['disk_guid'],
            'primary': primary, 'backup': backup,
            'primary_entries_sha256': actual['primary_entries_sha256'],
            'backup_entries_sha256': actual['backup_entries_sha256'],
            'entries_identical': True,
            'partitions': partitions, 'vacant_slots': actual['vacant_slots'],
        },
        'partitions': {
            'userdata': _public(actual['userdata']),
            'super_ext': _public(actual['super_ext']),
            'unixnu': None if actual['unixnu'] is None else _public(actual['unixnu']),
        },
        'neighbor': neighbor,
        'provenance': observed.get('provenance', {}),
    }
    manifest['integrity'] = digest(canonical(manifest))
    return manifest


__all__ = ['IdentityError', 'build_manifest', 'digest', 'canonical']
