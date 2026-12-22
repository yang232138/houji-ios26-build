from pathlib import Path
import lzma, struct, hashlib, zlib

W = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6/work/a42')

def sha(b):
    return hashlib.sha256(b).hexdigest()

data = (W / 'data.hfs').read_bytes()
orig = (W / 'system.hfs').read_bytes()
new = (W / 'system-a42.hfs').read_bytes()
assert sha(data) == '7c881c13eead461749eaa1a95721d18d17d754280847caf6dabb6c3f89f751d6'
assert len(orig) == 201326592 and len(data) == 25165824

def compress(path, raw):
    output = W / path
    if output.exists():
        output.unlink()
    compressor = lzma.LZMACompressor(format=lzma.FORMAT_ALONE, filters=[
        {'id': lzma.FILTER_LZMA1, 'preset': 9 | lzma.PRESET_EXTREME, 'dict_size': 128 << 20}])
    with output.open('xb') as out:
        for at in range(0, len(raw), 1 << 20):
            out.write(compressor.compress(raw[at:at + (1 << 20)]))
        out.write(compressor.flush())
    with output.open('r+b') as f:
        assert f.read(13)[5:13] == b'\xff' * 8
        f.seek(5); f.write(struct.pack('<Q', len(raw)))
    return output.read_bytes()

base = compress('original-root.edk2.lzma', orig + data)
assert len(base) == 42549025, len(base)
assert sha(b'HOUJILZ1' + base) == '5342bf531089ab26781b2fa2e77c7a0c1df65e77fa0b6bbcfb9116ecd1ab7a5b'
print('original recompression EXACT', len(base), flush=True)
comp = compress('root-a42.edk2.lzma', new + data)
wrap = b'HOUJILZ1' + comp
(W / 'root-a42.lzma').write_bytes(wrap)
print('new compressed', len(comp), 'wrap', len(wrap), 'sha', sha(wrap), flush=True)
print('new root sha', sha(new + data), 'crc32', f'{zlib.crc32(new + data):08x}')
print('delta compressed', len(comp) - len(base))
