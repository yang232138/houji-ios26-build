from pathlib import Path
import lzma, struct, hashlib, zlib, json

PROJECT = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6')
W = PROJECT / 'work/a47'
A46 = PROJECT / 'work/a46'
def sha(b): return hashlib.sha256(b).hexdigest()
system = (W / 'system-a47.hfs').read_bytes()
data = (W / 'data-a47.hfs').read_bytes()
prior = (A46 / 'root.hfs').read_bytes()
new = system + data
assert sha(prior) == 'fc72d249c989ecadc25afe4910981aa5d2318e3764ca39ee52e54d46f92ac36b'
assert len(system) == 201326592 and len(data) == 25165824 and len(new) == 226492416
assert sha(data) == '35a25831550678e0dbabe69d403c3c1b963ab4c6a8196149775c4fb98ceeadb9'
assert sha(system) == '2b7d5d3d0401aa92963edee2fa8971232f306f7d03f26cb69825f16c6e41048a'
(W / 'root.hfs').write_bytes(new)
compressor = lzma.LZMACompressor(format=lzma.FORMAT_ALONE, filters=[
    {'id': lzma.FILTER_LZMA1, 'preset': 9 | lzma.PRESET_EXTREME, 'dict_size': 128 << 20}])
out = W / 'root-a47.edk2.lzma'
assert not out.exists()
with out.open('xb') as f:
    for at in range(0, len(new), 1 << 20):
        f.write(compressor.compress(new[at:at + (1 << 20)]))
    f.write(compressor.flush())
with out.open('r+b') as f:
    assert f.read(13)[5:13] == b'\xff' * 8
    f.seek(5); f.write(struct.pack('<Q', len(new)))
comp = out.read_bytes(); wrap = b'HOUJILZ1' + comp
(W / 'root-a47.lzma').write_bytes(wrap)
h = json.loads((A46 / 'hfs.json').read_text())
h.update(hfs_bytes=len(new), hfs_sha256=sha(new), hfs_crc32=f'{zlib.crc32(new):08x}',
         compressed_bytes=len(wrap), compressed_sha256=sha(wrap),
         system={'bytes':201326592, 'block_size':4096, 'blocks':49152, 'sha256':sha(system)},
         data={'bytes':25165824, 'block_size':4096, 'blocks':6144, 'sha256':sha(data)})
(W / 'hfs.json').write_text(json.dumps(h, indent=2) + '\n')
print(json.dumps(h, indent=2))
print('compressed delta vs A4.6', len(wrap) - 42535812)
