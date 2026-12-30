from pathlib import Path
import sys,subprocess,hashlib,shutil,tempfile,importlib.util,re,zlib
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'userdata-u2'))
import check
import gpt_overlay
def exercise(path,qualified):
    with tempfile.TemporaryDirectory() as name:
        folder=Path(name)
        for p in path.iterdir():
            if p.is_file():shutil.copyfile(p,folder/p.name)
        hook=folder/'mock-hook'
        hook.write_text("houji_ufs_root_attach(); houji_ufs_cache_readonly")
        check.apply_overlay(folder,folder/'houji_usb_debug.c',hook)
        gpt_overlay.apply(folder)
        for name in ('U2Probe.inc','U2Discovery.h','RootCommands.h','U311Export.inc','HoujiUfsRead.cpp','U23Restore.inc','U23State.inc'):
            assert (qualified/name).read_text()==(folder/name).read_text(),name
        probe=(folder/'U2Probe.inc').read_text()
        assert probe.count('hostRead4k(')==2 and 'u31Publish' not in probe
        (folder/'U2Harness.inc').write_text(probe.replace('houjiStockGptError(', 'fixtureStock('))
        harness=check.generate(folder,(folder/'HoujiUfsRead.cpp').read_text())
        anchor='const uint8_t *src=lba==1?'
        assert harness.count(anchor)==1
        harness=harness.replace(anchor,'''if (!lba) {
                    assert(operations==7 && cdb[8]==1);
                    memset(data,0,4096);
                    data[450]=0xee;
                    data[454]=1;
                    data[510]=85;
                    data[511]=170;
                    if (inject("pmbr-timeout")) return;
                } else {
                '''+anchor).replace('if(lba==last && inject("timeout"))return;', 'if(lba==last && inject("timeout"))return;\n                }')
        harness=harness.replace('*out=1;', '*out=UINT64_MAX;')
        (folder/'mock.cpp').write_text('#define NSEC_PER_SEC 1000000000\n'+harness)
        ex=folder/'sim'
        subprocess.run(['clang++','-std=c++17','-Werror','-Wall','-Wextra','-Wno-unused-variable','-Wno-unused-function','-I',folder,'-I',check.HERE,folder/'mock.cpp','-lcrypto','-o',ex],check=True)
        for fault in ['good','absent','timeout','unstable','pmbr-timeout','dma-stuck','usb-off','pass']:
            log=subprocess.check_output([ex,fault],timeout=9)
            lines=[l for l in log.splitlines() if l.startswith(b'U2 ')]
            for line in lines:
                body,crc=line.rsplit(b' *',1)
                assert len(line)<340 and int(crc,16)==zlib.crc32(body)
            exported=[l for l in lines if b' piece ' in l]
            if fault in ['pass','good']:
                assert len(exported)==448 and b'COMMANDS=7' in log, log[-100:]
                for i in range(2):
                    part=exported[224*i:224*i+224]
                    image=b''.join(bytes.fromhex(z.split(b' hex=')[1].split()[0].decode())for z in part)
                    assert len(image)==28672 and image[510:512]==b'\x55\xaa'
                    assert image[4096:4104]==image[-4096:-4088]==b'EFI PART'
                    assert image[8192:16384]==image[16384:24576]
                    assert hashlib.sha256(image).hexdigest().encode()in log
                if fault=='good':(qualified.parent/'fixture.bin').write_bytes(b'\n'.join(lines)+b'\n')
            else:assert not exported
            print('PASS',fault,len(exported),log.split(b'COMMANDS=')[-1].strip()[:3])
if __name__=='__main__':
    exercise(*map(Path,sys.argv[1:]))
