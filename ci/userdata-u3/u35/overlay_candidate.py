"""Verify small local inputs, create one candidate-only System increment. No mount/extract/volume access."""
import argparse, hashlib, io, json, plistlib, tarfile
from pathlib import Path, PurePosixPath
from macho import check,require

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def stage(previous,manifest,job,destination):
    data=previous/'u34-data-dirs.tar'
    proposal=previous/'u34-system-overlay-proposal.tar'
    exe=job/'houji35-launch'
    pc=[l.split()[0] for l in (job/'dynamic.nm').read_text().splitlines() if l.endswith(' T _main')]
    require(len(pc)==1 and (job/'dynamic.undefined').stat().st_size==0,'entry/binds')
    signed=check(exe,'dynamic',int(pc[0],16))
    require(signed==json.loads((job/'dynamic.json').read_text()) and
            digest(exe)==digest(job/'pid1-dynamic'),'link receipt')
    rows=json.loads(manifest.read_text())['entries']
    allowed={e['path']:e for e in rows}
    marker='.houji34-data-v1'
    require(len(allowed)==len(rows)==104,'Data manifest')
    with tarfile.open(data,'r:') as src:
        items=src.getmembers()
        require(len(items)==104 and items[-1].name==marker,'marker must be last')
        for item in items:
            name=item.name
            require(name in allowed and str(PurePosixPath(name))==name and
                    '..' not in PurePosixPath(name).parts and not name.startswith('/'),'unsafe path')
            row=allowed.pop(name)
            require((item.uid,item.gid,item.mode)==(row['uid'],row['gid'],int(row['mode'],8)),'Data metadata')
            if name==marker:
                require(item.isreg() and item.mode==0o600 and not item.uid and not item.gid and
                    src.extractfile(item).read()==b'HOUJI34 HFSX DATA V1\n','marker')
            else:
                require(item.isdir() and item.size==0 and row['type']=='d','unexpected member')
    key='System/Library/LaunchDaemons/com.apple.mobile.keybagd.plist'
    rc='redwood/etc/rc'
    launcher='redwood/sbin/houji35-launch'
    with tarfile.open(proposal,'r:') as src:
        require(sorted(src.getnames())==sorted([rc,key]),'system changes')
        for item in src:
            require(item.isreg() and (item.uid,item.gid,item.mode)==(0,0,0o644),'source metadata')
        plist=src.extractfile(key).read()
        job_spec=plistlib.loads(plist)
        require(job_spec['Label']=='com.apple.mobile.keybagd' and
            job_spec['ProgramArguments']==['/usr/libexec/keybagd','-t','15'] and
            len(job_spec['MachServices'])==2,'resident service contract')
        require(src.extractfile(rc).read()==b'exec /redwood/sbin/houji34-launch\n','unexpected rc')
    # Private build, no install routine. Write the redirect last.
    payload={key:(plist,0o644), launcher:(exe.read_bytes(),0o755),
             rc:(('exec /'+launcher+'\n').encode(),0o644)}
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode='w',format=tarfile.USTAR_FORMAT) as dest:
        for path,(raw,mode) in payload.items():
            tar=tarfile.TarInfo(path)
            tar.mode,tar.size=mode,len(raw)
            dest.addfile(tar,io.BytesIO(raw))
    with tarfile.open(fileobj=io.BytesIO(buf.getvalue())) as tar:
        require(tar.getnames()==list(payload),'order')
        for member in tar:
            body,mode=payload[member.name]
            require((member.mode,member.uid,member.gid)==(mode,0,0) and member.isreg()
                  and tar.extractfile(member).read()==body,'archive verification')
    if destination.exists():
        require(destination.read_bytes()==buf.getvalue(),'refusing to replace existing proposal')
    else:
        with destination.open('xb') as fp:
            fp.write(buf.getvalue())
    return dict(system_members=len(payload),directories=103,marker_last=True,launcher=signed['sha256'],
        legacy_data_tar=digest(data),system_proposal=digest(destination),installed=False,
        runtime='NOT_RUN',write_grant=False)

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for field in ('previous','manifest','job','destination'):
        parser.add_argument(field,type=Path)
    print(json.dumps(stage(**vars(parser.parse_args())),indent=2))
