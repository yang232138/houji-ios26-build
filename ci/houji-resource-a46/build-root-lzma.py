from pathlib import Path
import lzma, struct, hashlib, zlib, json

PROJECT = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6')
W = PROJECT / 'work/a46'; A45 = PROJECT / 'work/a45'
def sha(b): return hashlib.sha256(b).hexdigest()
system = (W / 'system-a46.hfs').read_bytes()
data = (W / 'data.hfs').read_bytes()
prior = (A45 / 'root.hfs').read_bytes()
new = system + data
assert sha(prior) == 'd7498ad259f630391465cc3bc627d64b1685e83cf58bb4ca36f2fc1470574bce'
assert len(system) == 201326592 and len(data) == 25165824 and len(new) == 226492416
assert sha(data) == 'e588922fa8ea1b01808b3e45a801ced801b9deaa18332e2969f54425274cc5d3'
assert sha(system) == 'd8a5d74026ef0afef5696d16378dccccd88ce67cb1a211a2f13c11056b430b59'
(W / 'root.hfs').write_bytes(new)
compressor = lzma.LZMACompressor(format=lzma.FORMAT_ALONE, filters=[
    {'id': lzma.FILTER_LZMA1, 'preset': 9 | lzma.PRESET_EXTREME, 'dict_size': 128 << 20}])
out = W / 'root-a46.edk2.lzma'
assert not out.exists()
with out.open('xb') as f:
    for at in range(0, len(new), 1 << 20):
        f.write(compressor.compress(new[at:at + (1 << 20)]))
    f.write(compressor.flush())
with out.open('r+b') as f:
    assert f.read(13)[5:13] == b'\xff' * 8
    f.seek(5); f.write(struct.pack('<Q', len(new)))
comp = out.read_bytes(); wrap = b'HOUJILZ1' + comp
(W / 'root-a46.lzma').write_bytes(wrap)
h = json.loads((A45 / 'hfs.json').read_text())
h.update(hfs_bytes=len(new), hfs_sha256=sha(new), hfs_crc32=f'{zlib.crc32(new):08x}',
         compressed_bytes=len(wrap), compressed_sha256=sha(wrap),
         system={'bytes':201326592, 'block_size':4096, 'blocks':49152, 'sha256':sha(system)},
         data={'bytes':25165824, 'block_size':4096, 'blocks':6144, 'sha256':sha(data)})
(W / 'hfs.json').write_text(json.dumps(h, indent=2) + '\n')
print(json.dumps(h, indent=2))
print('compressed delta', len(wrap) - 42540688)
