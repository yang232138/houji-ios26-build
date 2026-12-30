"""Linux host CLI. Cross-check the in-memory rehearsal using util-linux 2.40+."""
import json
import struct
import tempfile
import subprocess
from pathlib import Path
import layout


def check():
    if not __debug__:
        raise RuntimeError("run with assertions")
    expected = layout.exercise()
    with tempfile.TemporaryDirectory() as folder:
        image=Path(folder)/"fixture.gpt"
        with image.open('xb') as f:
            f.truncate(layout.N*layout.B)
            protective=bytearray(512)
            protective[450]=238
            struct.pack_into('<II',protective,454,1,layout.N-1)
            protective[-2:]=b'\x55\xaa'
            f.seek(0)
            f.write(protective)
        def compare(which):
            cmd=['sfdisk','--sector-size','4096']
            subprocess.run([*cmd,'--verify',image],check=True,capture_output=True)
            result=json.loads(subprocess.check_output([*cmd,'--json',image]))
            g=result['partitiontable']
            assert g['label']=='gpt' and g['sectorsize']==layout.B
            assert g['firstlba']==6 and g['lastlba']==layout.N-6
            items={p['name']:(p['start'],p['start']+p['size']-1) for p in g['partitions']}
            assert items=={key:value[:2]for key,value in expected[which].items()}
            return g['partitions']
        def render(which):
            entries=bytearray(8192)
            for name,(lo,hi,i) in expected[which].items():
                entries[(i-1)*128:i*128]=layout.encode(name,lo,hi,457 if i==35 else i)
            fixture=layout.pair(entries)
            with image.open('r+b') as f:
                for at,b in fixture.items():
                    f.seek(at*layout.B)
                    f.write(b)
            return compare(which)
        old=render('before')
        new=render('after')
        for n in list(range(32))+[33]:
            assert old[n]==new[n]
        assert old[32]['uuid']==new[32]['uuid']
        assert old==render('before')
        print('PASS independent util-linux sfdisk 4Kn pre/post/restore and 33 protected identities')
if __name__=='__main__':
    check()
