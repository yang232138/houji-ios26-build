from pathlib import Path
import lzma, struct, hashlib, zlib, json

PROJECT = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6')
W = PROJECT / 'work/a43'
A42 = PROJECT / 'work/a42'

def sha(b): return hashlib.sha256(b).hexdigest()
data = (A42 / 'data.hfs').read_bytes()
prior = (A42 / 'root.hfs').read_bytes()
new = (W / 'system-a43.hfs').read_bytes() + data
assert sha(data) == '7c881c13eead461749eaa1a95721d18d17d754280847caf6dabb6c3f89f751d6'
assert len(new) == 226492416
assert len(prior) == len(new) and sha(prior) == '132ed4e64779d0942004d823651ad4d5352b1a34859346139f245c4c2b58c8e5'
system_sha = sha((W / 'system-a43.hfs').read_bytes())
(W / 'root.hfs').write_bytes(new)
compressor = lzma.LZMACompressor(format=lzma.FORMAT_ALONE, filters=[
    {'id': lzma.FILTER_LZMA1, 'preset': 9 | lzma.PRESET_EXTREME, 'dict_size': 128 << 20}])
out = W / 'root-a43.edk2.lzma'
assert not out.exists()
with out.open('xb') as f:
    for at in range(0, len(new), 1 << 20):
        f.write(compressor.compress(new[at:at + (1 << 20)]))
    f.write(compressor.flush())
with out.open('r+b') as f:
    assert f.read(13)[5:13] == b'\xff' * 8
    f.seek(5); f.write(struct.pack('<Q', len(new)))
comp = out.read_bytes(); wrap = b'HOUJILZ1' + comp
(W / 'root-a43.lzma').write_bytes(wrap)
h = json.loads((A42 / 'hfs.json').read_text())
h.update(hfs_bytes=len(new), hfs_sha256=sha(new), hfs_crc32=f'{zlib.crc32(new):08x}',
         compressed_bytes=len(wrap), compressed_sha256=sha(wrap),
         system={'bytes':201326592, 'block_size':4096, 'blocks':49152,
                 'sha256':system_sha})
(W / 'hfs.json').write_text(json.dumps(h, indent=2) + '\n')
print(json.dumps(h, indent=2))
print('compressed delta', len(wrap) - 42534500)
