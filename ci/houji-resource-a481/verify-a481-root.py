from pathlib import Path
import runpy, hashlib, struct, json, zlib, sys, lzma

P=Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6')
W=P/'work/a481'
mod=runpy.run_path(str(P/'work/audit-houji-apps.py'))
hfs_catalog=mod['hfs_catalog']; summarize=mod['summarize']
ct=runpy.run_path('/mnt/d/Codex/2026-12-14/xiaomi-14-houji-soc-snapdragon-8/work/collect-pid1-restore.py')
pre=(W/'preflight.py').read_text()
ns=globals()
exec(pre[pre.index('def sha('):pre.index('ref=out/')],ns)
img=P/'outputs/resource-a481.img'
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
assert hs=='82f1b400d94aae92b579a7ccff65bf36b2e20bc3cb87c99c1a2bcc1abe9aadd7' and len(helper)==105296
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
assert cdhash=='9d6f537b01f541ca636a231f0372f1d43a2e8882'
data_raw=root[201326592:]
drecs,dfork=hfs_catalog(data_raw); dsum=summarize(drecs)
assert dsum['/keybags']=={'type':'dir','uid':0,'gid':0,'mode':'0o700','size':None}
assert dsum['/keybags/persona.kb']=={'type':'file','uid':0,'gid':0,'mode':'0o600','size':133}
persona=dfork(drecs['/keybags/persona.kb'])
assert hashlib.sha256(persona).hexdigest()=='68a5d13f0e3ac61e8e8451ff048b2aee03b0cfabd8ad40f345ef8f175e0c286f'

sim=json.loads((P/'work/a47/system-install.json').read_text())
cm_files=[f for f in sim['container_manager_files'] if f['kind']=='file']
for f in cm_files:
    assert f['path'] in recs, f['path']
    assert hashlib.sha256(fork(recs[f['path']])).hexdigest()==f['sha256'], f['path']
di=json.loads((P/'work/a47/data-install.json').read_text())
for d in di['added_empty_directories']:
    assert d['path'].startswith('/private/var/')
    rel='/'+d['path'][len('/private/var/'):]
    assert dsum.get(rel)=={'type':'dir','uid':d['uid'],'gid':d['gid'],'mode':d['mode'],'size':None}, (rel,dsum.get(rel),d)
report={'system_sha256':hashlib.sha256(sysraw).hexdigest(),'data_sha256':hashlib.sha256(root[201326592:]).hexdigest(),
 'root_sha256':hashlib.sha256(root).hexdigest(),'root_crc32':f'{zlib.crc32(root):08x}',
 'Applications':summ['/Applications'],'Applications_children':[],
 'helper':{'sha256':hs,'size':len(helper),'cdhash':cdhash,'arch':'arm64','uid':summ[hp]['uid'],'gid':summ[hp]['gid'],'mode':summ[hp]['mode']},
 'hfs_entries':len(recs),'container_manager_files_verified':len(cm_files),'data_dirs_verified':len(di['added_empty_directories']),'persona':{'path':'/private/var/keybags/persona.kb','bytes':len(persona),'sha256':hashlib.sha256(persona).hexdigest(),'uid':0,'gid':0,'mode':'0o600','keybags_mode':'0o700'},'status':'PASS'}
(W/'root-verification.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
