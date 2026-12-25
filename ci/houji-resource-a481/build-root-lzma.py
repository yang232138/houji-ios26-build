from pathlib import Path
import lzma, struct, hashlib, zlib, json

PROJECT = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6')
W = PROJECT / 'work/a481'
A46 = PROJECT / 'work/a47'
def sha(b): return hashlib.sha256(b).hexdigest()
system = (W / 'system-a481.hfs').read_bytes()
data = (W / 'data-a481.hfs').read_bytes()
prior = (A46 / 'root.hfs').read_bytes()
new = system + data
assert sha(prior) == '59a2d550350ba26aa3f34bcd81505434da35be9b6008c80cb788440ce3d621d7'
assert len(system) == 201326592 and len(data) == 25165824 and len(new) == 226492416
assert sha(data) == '35a25831550678e0dbabe69d403c3c1b963ab4c6a8196149775c4fb98ceeadb9'
assert sha(system) == 'c19c3bc915a9791f2bf83abafa0169d53e338e2f4ae3126eda548c9e64bb2f52'
(W / 'root.hfs').write_bytes(new)
compressor = lzma.LZMACompressor(format=lzma.FORMAT_ALONE, filters=[
    {'id': lzma.FILTER_LZMA1, 'preset': 9 | lzma.PRESET_EXTREME, 'dict_size': 128 << 20}])
out = W / 'root-a481.edk2.lzma'
assert not out.exists()
with out.open('xb') as f:
    for at in range(0, len(new), 1 << 20):
        f.write(compressor.compress(new[at:at + (1 << 20)]))
    f.write(compressor.flush())
with out.open('r+b') as f:
    assert f.read(13)[5:13] == b'\xff' * 8
    f.seek(5); f.write(struct.pack('<Q', len(new)))
comp = out.read_bytes(); wrap = b'HOUJILZ1' + comp
(W / 'root-a481.lzma').write_bytes(wrap)
h = json.loads((A46 / 'hfs.json').read_text())
h.update(hfs_bytes=len(new), hfs_sha256=sha(new), hfs_crc32=f'{zlib.crc32(new):08x}',
         compressed_bytes=len(wrap), compressed_sha256=sha(wrap),
         system={'bytes':201326592, 'block_size':4096, 'blocks':49152, 'sha256':sha(system)},
         data={'bytes':25165824, 'block_size':4096, 'blocks':6144, 'sha256':sha(data)})
(W / 'hfs.json').write_text(json.dumps(h, indent=2) + '\n')
print(json.dumps(h, indent=2))
print('compressed delta vs A4.6', len(wrap) - 42535812)
