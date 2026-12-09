#!/usr/bin/env python3
"""Build the board system-app registration helper. No image or device writes."""
from pathlib import Path
import argparse
import hashlib
import json
import plistlib
import subprocess

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--profile', choices=('ios16', 'ios26'), default='ios16')
donor = parser.add_mutually_exclusive_group()
donor.add_argument('--system-root', type=Path, help='Read-only donor root for the iOS26 catalog')
donor.add_argument('--donor-catalog', type=Path, help='Verified application identities exported from the 23G90 donor')
parser.add_argument('--output', type=Path, required=True)
args = parser.parse_args()
if args.profile == 'ios26' and not (args.system_root or args.donor_catalog):
    parser.error('iOS26 requires --system-root or --donor-catalog')
if args.donor_catalog is not None and args.profile != 'ios26':
    parser.error('--donor-catalog requires the ios26 profile')
out = args.output.resolve()
out.mkdir(parents=True, exist_ok=False)
source = ROOT / 'userland/apps'
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
inputs = {str(p.relative_to(ROOT)): sha(p) for p in source.iterdir() if p.is_file()}
catalog = json.loads((source / 'system-apps.json').read_text())
catalog_receipt = {}
if args.donor_catalog is not None:
    donor_data = args.donor_catalog.read_bytes()
    exported = json.loads(donor_data)
    applications = exported.get('applications')
    if (exported.get('build') != '23G90' or exported.get('version') != '26.6.2' or
            exported.get('launchd_sha256') != 'ea7e8675014ab69e0360ced7d8f03fe9593aaa3f446087d48162ef4e7749cf06' or
            not isinstance(applications, dict) or not applications):
        raise ValueError('Expected a catalog from the 23G90 donor')
    if (any(not name.endswith('.app') or name == '.app' or any(char in name for char in '/\\\x00') or
            not isinstance(bundle_id, str) or not bundle_id.startswith('com.apple.')
            for name, bundle_id in applications.items()) or len(set(applications.values())) != len(applications)):
        raise ValueError('Unexpected application name or identifier in the donor catalog')
    catalog = {'applications': applications}
    catalog_receipt['donor_catalog_sha256'] = hashlib.sha256(donor_data).hexdigest()
elif args.profile == 'ios26':
    applications = {}
    bundle_names = {}
    for relative in ('Applications', 'private/var/staged_system_apps'):
        directory = args.system_root.resolve() / relative
        if not directory.is_dir() or directory.is_symlink():
            continue
        for bundle in sorted(directory.glob('*.app')):
            info = bundle / 'Info.plist'
            if bundle.is_symlink() or not info.is_file() or info.is_symlink():
                continue
            metadata = plistlib.loads(info.read_bytes())
            identifier = metadata.get('CFBundleIdentifier')
            executable = metadata.get('CFBundleExecutable')
            if not isinstance(identifier, str) or not identifier.startswith('com.apple.') or not isinstance(executable, str):
                continue
            if '/' in executable or executable in ('.', '..') or not (bundle / executable).is_file():
                continue
            if identifier in bundle_names and bundle_names[identifier] != bundle.name:
                raise ValueError('Ambiguous stock application identifier: ' + identifier)
            if bundle.name in applications and applications[bundle.name] != identifier:
                raise ValueError('Ambiguous stock application directory: ' + bundle.name)
            bundle_names[identifier] = bundle.name
            applications[bundle.name] = identifier
    if not applications:
        raise ValueError('No original iOS26 application bundles found')
    catalog = {'applications': applications}
if args.profile == 'ios26':
    (out / 'donor-apps.json').write_text(json.dumps(catalog, indent=2) + '\n')

identifier = hashlib.sha256(json.dumps(inputs if args.profile == 'ios16' else {'source': inputs, 'catalog': catalog}, sort_keys=True).encode()).hexdigest()
entries = ',\n'.join('@' + json.dumps(k) + ':@' + json.dumps(v) for k,v in catalog['applications'].items())
(out / 'SystemAppsManifest.h').write_text('static NSString *const kSystemAppsManifest=@"' + identifier + '";\n'
    'static NSDictionary *expectedSystemApps(void){return @{\n' + entries + '\n};}\n')
sdk = subprocess.check_output(['xcrun','--sdk','iphoneos','--show-sdk-path'], text=True).strip()
binary = out / 'houji-system-apps'
command = ['xcrun','clang','-target',('arm64e-apple-ios26.0' if args.profile == 'ios26' else 'arm64-apple-ios16.0'),'-isysroot',sdk,'-O2',
           '-fstack-protector-strong','-fobjc-arc','-Wall','-Wextra','-Werror',
           '-Wno-deprecated-declarations','-I',str(out),str(source/'HoujiSystemApps.m'),
           '-framework','Foundation','-o',str(binary)]
if args.profile == 'ios26':
    command.insert(2, '-DHOUJI_SYSTEM_APPS_IOS26=1')
(out/'compile-command.json').write_text(json.dumps(command,indent=2)+'\n')
with (out/'compile.log').open('w') as log:
    subprocess.run(command,check=True,stdout=log,stderr=subprocess.STDOUT)
subprocess.run(['codesign','--force','--sign','-','--timestamp=none','--entitlements',
                str(source/'entitlements.plist'),str(binary)],check=True)
subprocess.run(['codesign','--verify','--strict',str(binary)],check=True)
assert all(sha(ROOT/name)==digest for name,digest in inputs.items())
(out/'build-result.json').write_text(json.dumps({'status':'BUILT_NOT_RUNTIME_VERIFIED',
    'source_inputs':inputs,'manifest':identifier,'binary_sha256':sha(binary),
    'profile':args.profile, 'architecture':'arm64e' if args.profile == 'ios26' else 'arm64',
    'expected_system_apps':len(catalog['applications']),'phone_accessed':False, **catalog_receipt},indent=2)+'\n')
print('Built and signed system-app registrar; actual OS registration is unverified')
