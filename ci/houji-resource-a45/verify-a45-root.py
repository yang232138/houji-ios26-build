from pathlib import Path
import runpy, hashlib, struct, json, zlib, sys, lzma

P=Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6')
W=P/'work/a45'
mod=runpy.run_path(str(P/'work/audit-houji-apps.py'))
hfs_catalog=mod['hfs_catalog']; summarize=mod['summarize']
ct=runpy.run_path('/mnt/d/Codex/2026-12-14/xiaomi-14-houji-soc-snapdragon-8/work/collect-pid1-restore.py')
pre=(W/'preflight.py').read_text()
ns=globals()
exec(pre[pre.index('def sha('):pre.index('ref=out/')],ns)
img=P/'outputs/resource-a45.img'
a,h,fd,fat,dtb=ns['unpack'](img)
g=json.loads((W/'preflight.json').read_text())
off,n,_=g['fat']['Payloads/restore.lzma']; root=ns['lzma'].decompress(fat[off:off+n][8:],format=ns['lzma'].FORMAT_ALONE)
h=json.loads((W/'hfs.json').read_text())
assert hashlib.sha256(root).hexdigest()==h['hfs_sha256']
assert hashlib.sha256(root[:201326592]).hexdigest()==h['system']['sha256']
assert hashlib.sha256(root[201326592:]).hexdigest()==h['data']['sha256']
sysraw=root[:201326592]
recs,fork=hfs_catalog(sysraw)
summ=summarize(recs)
assert summ['/Applications']['type']=='dir'
assert (summ['/Applications']['uid'],summ['/Applications']['gid'],summ['/Applications']['mode'])==(0,80,'0o775')
assert not any(k.startswith('/Applications/') and k!='/Applications' for k in recs)
hp='/usr/appleinternal/sbin/launchd.houji-data'
helper=fork(recs[hp]); hs=hashlib.sha256(helper).hexdigest()
assert hs=='044a5d878b34e5fe5c62171d548339f77e7fcfa2fddc3523a485ed836c424f1a'
assert (summ[hp]['uid'],summ[hp]['gid'],summ[hp]['mode'])==(0,0,'0o755')
# Mach-O code directory (the helper is arm64, not arm64e).
magic,cpu,sub=struct.unpack_from('<III',helper,0); ncmd=struct.unpack_from('<I',helper,16)[0]
assert (magic,cpu,sub)==(0xfeedfacf,0x0100000c,0)
pos=32; sig=None
for _ in range(ncmd):
    cmd,size=struct.unpack_from('<II',helper,pos)
    if cmd==0x1d: sig=helper[pos:pos+size]
    pos+=size
assert sig
cdhash=ct['verify_code_directory'](helper,sig,hp)
assert cdhash=='f0b9c72e0d9ca49b51b3988f39738d234c37f463'
report={'system_sha256':hashlib.sha256(sysraw).hexdigest(),'data_sha256':hashlib.sha256(root[201326592:]).hexdigest(),
 'root_sha256':hashlib.sha256(root).hexdigest(),'root_crc32':f'{zlib.crc32(root):08x}',
 'Applications':summ['/Applications'],'Applications_children':[],
 'helper':{'sha256':hs,'size':len(helper),'cdhash':cdhash,'arch':'arm64','uid':summ[hp]['uid'],'gid':summ[hp]['gid'],'mode':summ[hp]['mode']},
 'hfs_entries':len(recs),'status':'PASS'}
(W/'root-verification.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
