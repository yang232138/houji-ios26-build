"""Prepare verified 23G90 inputs for macOS root volume assembly."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import plistlib
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import zipfile

donor = runpy.run_path(str(Path(__file__).with_name('check-donor-volumes.py')))
digest = donor['digest']
GIB = 1024**3
IPSW_SHA256 = '0ca5a8e383df508b464951410e9e8d627ead8454e47b57c21d06a27d0d04598c'
ARTIFACTS = {
    'helpers': (16257073147, 'ca50e9a72f439ed399080db2650504b5ed3f68f3281356a950452f7e6b03a58a'),
    'apps': (16257092441, '53381cfefc76c8d6baad5d518b44458062f27828596419f8eb91746c00a68e84'),
    'compat': (16256070917, '52e61477eab84bac61fe8a75c36b69f565e51c5b047e44daeca677ca6c111f51'),
    'metal': (16263263462, '80e5b756dd42fe3b7092f47c9accc7e6ecdf331f51ef1e6a2d96f70fe236a31c'),
}


def run(*command, **kwargs):
    return subprocess.run(list(map(str, command)), check=True, **kwargs)


def collect_artifacts(directory):
    outputs = {}
    for name, (artifact_id, wanted) in ARTIFACTS.items():
        archive = directory / (name + '.zip')
        with archive.open('xb') as stream:
            run('gh', 'api', f"repos/{os.environ['GITHUB_REPOSITORY']}/actions/artifacts/{artifact_id}/zip", stdout=stream)
        if digest(archive, 'sha256') != wanted:
            raise ValueError(f'{name} ZIP does not match the verified artifact')
        output = directory / name
        with zipfile.ZipFile(archive) as package:
            package.extractall(output)
        if name == 'metal':
            with tarfile.open(output / 'houji-ios26-metal-bundle.tar.gz') as tar:
                tar.extractall(output, filter='data')
        outputs[name] = output
    return outputs


def collect_images(directory):
    unpacker = donor['download_unpacker'](directory)
    archive_path = directory / '23G90.ipsw'
    run('curl', '--fail', '--retry', '4', '--silent', '--show-error', '--location', '--output', archive_path, donor['IPSW'])
    if archive_path.stat().st_size != donor['IPSW_SIZE'] or digest(archive_path, 'sha256') != IPSW_SHA256:
        raise ValueError('The downloaded IPSW does not match 23G90')
    images = {}
    with zipfile.ZipFile(archive_path) as archive:
        raw_manifest = archive.read('BuildManifest.plist')
        manifest = plistlib.loads(raw_manifest)
        identity, = (item for item in manifest['BuildIdentities'] if item['Info']['DeviceClass'] == 'v53ap'
                     and item['Info']['Variant'] == 'Customer Erase Install (IPSW)')
        for key in ('OS', 'Cryptex1,SystemOS', 'Cryptex1,AppOS', 'Ap,ExclaveOS'):
            component = identity['Manifest'][key]
            member = component['Info']['Path']
            image = directory / Path(member).name
            with archive.open(member) as stream, image.open('xb') as out:
                shutil.copyfileobj(stream, out, length=4 * 1024**2)
            images[key] = (image, component['Digest'].hex())
    archive_path.unlink()
    opened = directory / 'opened'
    opened.mkdir()
    outputs = {}
    for key, (source, wanted) in images.items():
        image = source
        if source.suffix == '.aea':
            run(unpacker, 'fw', 'aea', source, '--output', opened)
            image = opened / source.with_suffix('').name
        actual = digest(image, 'sha384')
        if actual != wanted:
            raise ValueError(f'{key} differs from the build manifest')
        if image != source:
            source.unlink()
        outputs[key] = image
        print(json.dumps({'component': key, 'bytes': image.stat().st_size, 'sha384': actual,
                          'matches_manifest': actual == wanted}), flush=True)
    return outputs


@contextmanager
def attach(image, *options):
    metadata = plistlib.loads(run('hdiutil', 'attach', '-imagekey', 'diskimage-class=CRawDiskImage',
                                  '-plist', *options, image, stdout=subprocess.PIPE).stdout)
    entities = metadata['system-entities']
    device = next(item['dev-entry'] for item in entities if re.fullmatch(r'/dev/disk\d+', item.get('dev-entry', '')))
    try:
        yield device, entities
    finally:
        run('hdiutil', 'detach', device)


def empty_volume(directory):
    image = directory / 'empty.hfsx'
    with image.open('xb') as stream:
        stream.truncate(32 * GIB)
    with attach(image, '-nomount') as (device, entities):
        if len(entities) != 1 or entities[0].get('dev-entry') != device:
            raise ValueError('Expected just the newly attached empty disk image')
        run('sudo', '-n', '/sbin/newfs_hfs', '-s', '-b', '4096', '-v', 'HoujiSystem', device)
    return image


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assemble', action='store_true', help='Create the HFSX image after the assembly plan passes')
    args = parser.parse_args()
    directory = Path(os.environ['RUNNER_TEMP']).resolve() / 'houji-root-plan'
    directory.mkdir()
    if shutil.disk_usage(directory).free < 32 * GIB:
        raise ValueError('Runner space is insufficient to stage the original IPSW and donor DMGs')
    source = Path('houji-source').resolve()
    reference = Path('houji-reference').resolve()
    artifacts = collect_artifacts(directory)
    os.environ.pop('GH_TOKEN', None)
    images = collect_images(directory)
    empty = empty_volume(directory)
    with ExitStack() as cleanup:
        mounts = {}
        for index, (key, image) in enumerate(images.items()):
            mount = directory / f'donor-{index}'
            mount.mkdir()
            _, entities = cleanup.enter_context(attach(image, '-readonly', '-owners', 'on', '-nobrowse', '-mountpoint', mount))
            if [item['mount-point'] for item in entities if 'mount-point' in item] != [str(mount)]:
                raise ValueError(f'{key} did not mount at the requested location')
            mounts[key] = mount
        userland = directory / 'userland'
        run('sudo', '-n', 'env', 'GIT_CONFIG_COUNT=1', 'GIT_CONFIG_KEY_0=safe.directory', f'GIT_CONFIG_VALUE_0={reference}',
            sys.executable, source / 'tools/build-ios26-userland.py', '--reference', reference, '--system-root', mounts['OS'],
            '--prebuilt-helpers', artifacts['helpers'], '--output', userland)
        command = ('sudo', '-n', sys.executable, source / 'tools/build-ios26-root.py', '--empty-hfsx', empty,
                   '--system-root', mounts['OS'], '--cryptex-os', mounts['Cryptex1,SystemOS'],
                   '--cryptex-app', mounts['Cryptex1,AppOS'], '--exclave', mounts['Ap,ExclaveOS'],
                   '--userland-build', userland, '--metal-build', artifacts['metal'], '--apps-build', artifacts['apps'],
                   '--compat-build', artifacts['compat'], '--output', directory / 'root-output')
        plan = run(*command, '--plan', stdout=subprocess.PIPE)
        json.loads(plan.stdout)
        (directory / 'root-plan.json').write_bytes(plan.stdout)
        print(plan.stdout.decode(), end='', flush=True)
        if args.assemble:
            run(*command)


if __name__ == '__main__':
    main()
