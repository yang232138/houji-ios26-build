"""Independent pre-boot gate for the single RAM-only A4.1 experiment."""
import hashlib,struct,sys,json,tomllib,zlib,lzma,contextlib,runpy,time
from pathlib import Path
here=Path('work/a481')
out=Path('outputs')
dest=out/'resource-a481'
img=out/'resource-a481.img'
target=json.loads(img.with_suffix('.json').read_text(encoding='utf-8-sig'))['sha256']['image']
if not __debug__: raise RuntimeError('assertions required')

def manifest():
    lines=(out/'resource-a481.sha256').read_text().splitlines()
    for line in lines:
        h,k=line.split(None,1)
        with open(k,'rb') as f: assert hashlib.file_digest(f,'sha256').hexdigest()==h,k
    assert len(lines)>=20 and hashlib.sha256(img.read_bytes()).hexdigest()==target
    return len(lines)

if __name__=='__main__':
    dest.mkdir(exist_ok=True)
    assert not (dest/'armed.json').exists()
    nentries=manifest()
    src=(here/'preflight.py').read_text()
    exec(src[src.index('def sha('):src.index('ref=out/')])
    base=runpy.run_path('work/boot-lsd1.py')
    base['check_candidate']()
    ref=out/'resource-a47.img'
    prior=js(ref.with_suffix('.json'))
    pp=prior['postpack_host_checks']['payload']
    meta=js(img.with_suffix('.json'))
    p=meta['postpack_host_checks']['payload']
    gate=js(here/'preflight.json')
    assert gate==meta['postpack_host_checks']['preflight'] and gate['result']=='PASS'
    assert target==gate['image_sha256']==meta['sha256']['image'] and img.stat().st_size==gate['image_bytes']
    assert meta['device']=='houji' and meta['single_use_private_trial'] and not meta['hardware_tested']
    a,h,fd,fat,dtb=unpack(img)
    a0,h0,fd0,fat0,dtb0=unpack(ref)
    delta=js(here/'firmware-delta.json')
    assert (a,h,dtb)==(a0,h0,dtb0) and delta['status']=='PASS'
    assert sha(fd0)==prior['sha256']['fd']==delta['prior_firmware_sha256']
    assert sha(fd)==meta['sha256']['fd']==delta['candidate_firmware_sha256']
    assert sha(fat)==p['sha256']==meta['ramdisk_sha256'] and meta['ram_payload_identity']['status']=='PASS'
    assert '%08x'%zlib.crc32(fat)==gate['crc32']==p['crc32']==meta['ram_payload_identity']['payload_crc32']
    assert p['hfs']==js(here/'hfs.json') and p['hfs']!=pp['hfs']
    assert p['files'].keys()==pp['files'].keys() and p['kernel_dram_window_bytes']==384<<20
    assert {k for k,v in p['files'].items() if pp['files'][k]!=v}=={'Payloads/kernel.macho','Payloads/kernel.macho.adt','Payloads/restore.lzma','Drivers/DarwinBoot.efi','EFI/UniXNU/unixnu.toml'}
    f,free,margin=audit(fat)
    assert free==gate['free_clusters'] and margin==gate['guard_margin']
    assert {k:list(f[h]) for k,h in p['files'].items()}==gate['fat'] and len(f)==len(p['files'])
    def get(k):
        i,n,_=gate['fat'][k]
        return fat[i:i+n]
    assert tomllib.loads(get('EFI/UniXNU/unixnu.toml').decode())['entry'][0]['args']==p['boot_args']==gate['boot_args']
    expected_new=pp['boot_args'].replace('ustacks_at=160','ustacks_at=220').replace(' applog=1','')+' ustacks2=lsd'
    assert p['boot_args']==expected_new==base['ARGS']+' exception_log_max_pid=1000 ustacks=usermanagerd ustacks_at=220 ustacks_threads=1 ustacks_count=1 ustacks2=lsd'
    adt=normalize(get('Payloads/kernel.macho.adt'))
    i=js(here.parent/'a47/preflight.json')['fat']['Payloads/kernel.macho.adt'][0]
    old=normalize(fat0[i:i+10796])
    assert adt[0]==old[0]
    root=get('Payloads/restore.lzma')
    assert root[:8]==b'HOUJILZ1' and p['embedded_restore_extent']['bytes']==len(root)
    assert p['embedded_restore_extent']['sha256']==sha(root)==p['hfs']['compressed_sha256']
    import subprocess
    raw=subprocess.run(['wsl.exe','-d','Ubuntu','--','python3','-B','-c',
        'import lzma,sys;sys.stdout.buffer.write(lzma.decompress(sys.stdin.buffer.read(),format=lzma.FORMAT_ALONE))'],
        input=root[8:],stdout=subprocess.PIPE,check=True,timeout=90).stdout
    assert len(raw)==int.from_bytes(root[13:21],'little')==226492416
    assert sha(raw)==p['hfs']['hfs_sha256'] and '%08x'%zlib.crc32(raw)==p['hfs']['hfs_crc32']==gate['ram_crc32']
    assert sha(raw[:201326592])==p['hfs']['system']['sha256'] and sha(raw[201326592:])==p['hfs']['data']['sha256']
    r=js(here/'artifact/kernel-receipt.json')
    check=js(here/'post-publish.json')
    assert check['status']=='PASS' and not check['undefined'] and check['image_sha256']==target
    assert p['ufs_cache_kernel']==r and sha(get('Payloads/kernel.macho'))==r['kernel_sha256']==check['kernel_sha256']
    assert all(r[k]==v for k,v in js(here/'expected.json').items()) and r['smmu_bounded_aperture']
    for entry in js(here.parent/'a31/baselines.json'):
        assert hashlib.sha256((out/('houji-23g90-usb-fullvolume-stock-graphics-'+entry['name']+'.img')).read_bytes()).hexdigest()==entry['sha256'].lower()
    print('Image, recovery, baseline and receipts validated',flush=True)
    sys.path.insert(0,str((here/'host').resolve()))
    import bridge
    volumes=[]
    with contextlib.ExitStack() as stack:
        files,pins=bridge.open_inputs(stack,Path.cwd(),Path('D:/Codex/2026-12-14/xiaomi-14-houji-soc-snapdragon-8'))
        peer=bridge.Peer(files,pins)
        for fp,table,digest in zip(files,pins,bridge.IDS):
            full=hashlib.sha256()
            for pin in table:
                data=fp.read(bridge.U)
                assert len(data)==bridge.U and hashlib.sha256(data).digest()==pin
                full.update(data)
            assert full.digest()==digest and not fp.read(1)
            volumes.append(dict(sha256=full.hexdigest(),chunks=len(table),mode=fp.mode,mtime=Path(fp.name).stat().st_mtime_ns))
        peer.close()
    report=dict(verified_at=time.time(),files=nentries,independent=gate,volumes=volumes,system=sha(raw[:201326592]),data=sha(raw[201326592:]),kernel=r['kernel_sha256'],result='PASS')
    (dest/'gate.json').write_text(json.dumps(report,indent=2))
    print('PASS',volumes)
