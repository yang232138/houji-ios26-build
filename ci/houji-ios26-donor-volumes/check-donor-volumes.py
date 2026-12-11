"""Verify small 23G90 donor volumes with macOS's native read-only mount."""

import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import tarfile
import urllib.request
import zipfile

IPSW = ('https://updates.cdn-apple.com/2026SummerFCS/f768ecdf-e037-44e6-bfa6-949b6d127c4f/'
        'iPhone18,1_26.6.2_23G90_Restore.ipsw')
IPSW_SIZE = 11518964040
MANIFEST_SHA256 = '0764b189502cfa2f3e2cc0350d1d8ab132d36916cbf25884ae76f7cb0a6d8973'
EXCLAVE_ARCHIVE_SHA256 = 'a4832351babcf09c3a25659b993aa946cc700fee9ec0a9b88a6ad4dfaf5c4bba'


class IpswRanges(io.RawIOBase):
    block_size = 4 * 1024**2

    def __init__(self):
        self.position = 0
        self.cached_start = -1
        self.cached_bytes = b''

    def tell(self):
        return self.position

    def seek(self, offset, whence=io.SEEK_SET):
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self.position, io.SEEK_END: IPSW_SIZE}[whence]
        self.position = base + offset
        if self.position < 0:
            raise ValueError('Invalid IPSW offset')
        return self.position

    def seekable(self):
        return True

    def readable(self):
        return True

    def read(self, size=-1):
        remaining = IPSW_SIZE - self.position
        count = min(size, remaining) if size >= 0 else remaining
        chunks = []
        while count > 0:
            start = self.position // self.block_size * self.block_size
            stop = min(start + self.block_size, IPSW_SIZE) - 1
            if start != self.cached_start:
                req = urllib.request.Request(IPSW, headers={'Range': f'bytes={start}-{stop}',
                                                           'Accept-Encoding': 'identity'})
                with urllib.request.urlopen(req, timeout=60) as response:
                    if response.status != 206 or response.headers.get('Content-Range') != f'bytes {start}-{stop}/{IPSW_SIZE}':
                        raise OSError('Unexpected IPSW range response')
                    contents = response.read(stop - start + 2)
                if len(contents) != stop - start + 1:
                    raise OSError('Short IPSW range response')
                self.cached_bytes, self.cached_start = contents, start
            offset = self.position - start
            chunk = self.cached_bytes[offset:offset + count]
            chunks.append(chunk)
            self.position += len(chunk)
            count -= len(chunk)
        return b''.join(chunks)


def digest(path, algorithm):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest()


def download_unpacker(directory):
    url = 'https://api.github.com/repos/blacktop/ipsw/releases/tags/v3.1.749'
    req = urllib.request.Request(url, headers={'User-Agent': 'houji-donor-preflight'})
    with urllib.request.urlopen(req, timeout=30) as response:
        release = json.load(response)
    assert release['tag_name'] == 'v3.1.749'
    asset, = (item for item in release['assets']
              if re.fullmatch(r'ipsw_3\.1\.749_(macos|darwin)_arm64\.tar\.gz', item['name'], re.I))
    expected = asset['digest'].removeprefix('sha256:')
    assert re.fullmatch('[0-9a-f]{64}', expected)
    archive = directory / 'ipsw-release.tar.gz'
    with urllib.request.urlopen(asset['browser_download_url'], timeout=60) as response, archive.open('wb') as out:
        shutil.copyfileobj(response, out)
    assert digest(archive, 'sha256') == expected
    binary = directory / 'ipsw'
    with tarfile.open(archive) as package:
        member, = (item for item in package if item.isfile() and Path(item.name).name == 'ipsw')
        binary.write_bytes(package.extractfile(member).read())
    binary.chmod(0o755)
    return binary


def inspect_mount(image, mount):
    mount.mkdir()
    attached = plistlib.loads(subprocess.check_output([
        'hdiutil', 'attach', '-imagekey', 'diskimage-class=CRawDiskImage', '-readonly', '-owners', 'on',
        '-nobrowse', '-mountpoint', str(mount), '-plist', str(image),
    ]))
    entities = attached['system-entities']
    # APFS can list both the backing disk image and a synthesized whole disk.
    device = next(item['dev-entry'] for item in entities if re.fullmatch(r'/dev/disk\d+', item.get('dev-entry', '')))
    try:
        assert [item['mount-point'] for item in entities if 'mount-point' in item] == [str(mount)]
        info = plistlib.loads(subprocess.check_output(['diskutil', 'info', '-plist', str(mount)]))
        if info.get('Writable') is not False:
            raise ValueError(f"Expected a read-only mount, got Writable={info.get('Writable')!r}")
        return {'name': info.get('VolumeName'), 'bus_protocol': info.get('BusProtocol'),
                'owners_enabled': info.get('GlobalPermissionsEnabled'),
                'read_only': True, 'top_level_entries': sorted(item.name for item in mount.iterdir())}
    finally:
        subprocess.run(['hdiutil', 'detach', device], check=True)


def main():
    directory = Path(os.environ['RUNNER_TEMP']).resolve() / 'houji-donor-volumes'
    directory.mkdir()
    free_bytes = shutil.disk_usage(directory).free
    print(f'macOS runner available bytes: {free_bytes}', flush=True)
    with IpswRanges() as ranges, zipfile.ZipFile(ranges) as archive:
        manifest_data = archive.read('BuildManifest.plist')
        assert hashlib.sha256(manifest_data).hexdigest() == MANIFEST_SHA256
        manifest = plistlib.loads(manifest_data)
        identity, = (item for item in manifest['BuildIdentities'] if item['Info']['DeviceClass'] == 'v53ap'
                     and item['Info']['Variant'] == 'Customer Erase Install (IPSW)')
        paths = {}
        for component in ('Cryptex1,AppOS', 'Ap,ExclaveOS'):
            member = identity['Manifest'][component]['Info']['Path']
            with archive.open(member) as stream, (directory / member).open('wb') as output:
                shutil.copyfileobj(stream, output, length=2 * 1024**2)
            paths[component] = directory / member
    exclave = paths['Ap,ExclaveOS']
    assert digest(exclave, 'sha256') == EXCLAVE_ARCHIVE_SHA256
    ipsw = download_unpacker(directory)
    opened = directory / 'opened'
    opened.mkdir()
    subprocess.run([str(ipsw), 'fw', 'aea', str(exclave), '--output', str(opened)], check=True)
    paths['Ap,ExclaveOS'] = opened / exclave.with_suffix('').name
    report = {'build': '23G90', 'runner_free_bytes': free_bytes, 'volumes': {}}
    for name, image in paths.items():
        actual = digest(image, 'sha384')
        assert actual == identity['Manifest'][name]['Digest'].hex(), name
        try:
            mount = inspect_mount(image, directory / ('app-mount' if name == 'Cryptex1,AppOS' else 'exclave-mount'))
        except (subprocess.CalledProcessError, ValueError, StopIteration, AssertionError) as exc:
            mount = {'error': f'{type(exc).__name__}: {exc}'}
        report['volumes'][name] = {'sha384': actual, 'bytes': image.stat().st_size, **mount}
    formatted = json.dumps(report, indent=2) + '\n'
    (directory / 'donor-volume-validation.json').write_text(formatted)
    print(formatted, end='')
    if any('error' in item for item in report['volumes'].values()):
        raise SystemExit('Donor mount verification failed')


if __name__ == '__main__':
    main()
