"""Single-use A4.1 host supervisor. RAM-only; no persistent-write commands."""
from gate import *
import os,subprocess,datetime
base=runpy.run_path('work/boot-lsd1.py')
os.environ['PYTHONPATH']=str(base['OLD']/'usb-pc-python')
sys.path.append(os.environ['PYTHONPATH'])
from serial.tools import list_ports

call,adb,prop,fb,ser=[base[k] for k in ('call','adb','prop','fastboot_devices','SERIAL')]

def event(stage,**fields):
    row=dict(stage=stage,at=datetime.datetime.now().astimezone().isoformat(),time_ns=time.monotonic_ns(),**fields)
    with (dest/'timeline.jsonl').open('a',encoding='utf8') as f:
        f.write(json.dumps(row)+'\n')
        f.flush()
        os.fsync(f.fileno())
    print(row,flush=True)
def once(name):
    with (dest/name).open('x') as f:
        json.dump(dict(time=time.time(),image_sha256=target,seconds=300),f)
        f.flush()
        os.fsync(f.fileno())
def bootid():
    v=adb('shell','cat','/proc/sys/kernel/random/boot_id')
    assert v.returncode==0 and len(v.stdout.strip())==36
    return hashlib.sha256(v.stdout.strip().encode()).hexdigest()
def verify():
    gate=json.loads((dest/'gate.json').read_text())
    assert gate['result']=='PASS' and 0<=time.time()-gate['verified_at']<1800
    assert gate['independent']['image_sha256']==target and manifest()==gate['files']
    sys.path.insert(0,str((here/'host').resolve()))
    import bridge
    with contextlib.ExitStack() as stack:
        files,pins=bridge.open_inputs(stack,Path.cwd(),Path('D:/Codex/2026-12-14/xiaomi-14-houji-soc-snapdragon-8'))
        bridge.Peer(files,pins).close()
        for f,row,h in zip(files,gate['volumes'],bridge.IDS):
            assert Path(f.name).stat().st_mtime_ns==row['mtime'] and h.hex()==row['sha256']
    assert not any((i.vid,i.pid,i.serial_number)==(0x1209,1,'HOUJIDBG001') for i in list_ports.comports())
    base['require_android']()
    return bootid()
def safety_stop(row):
    """Only conditions that make the evidence unsafe or untrustworthy."""
    if row['event']=='source_error':
        return 'source_error'
    if row['event']=='link_closed':
        return 'link_closed'
    if row['event']=='ack_stats':
        if row.get('bad_response',0):
            return 'bad_response'
        # Bad fs/read-write state: possible unintended write exposure.
        if row.get('md2_vfs')==3 or row.get('vfs')==3:
            return 'unexpected_writable_or_mismatched_mount'
    return None

def supervise(pc,initial):
    start=time.monotonic()
    while time.monotonic()-start<10:
        if pc.poll()!=None:raise RuntimeError('collector exited')
        if 'Waiting for the houji USB CDC test device' in (dest/'stderr.log').read_text():break
        time.sleep(.15)
    else:raise RuntimeError('collector not ready')
    assert all((dest/(k+'.jsonl')).exists() for k in ['status','io','events'])
    event('armed',pre_boot_id_hash=initial,product='houji',boot_completed=1)
    base['require_android']()
    assert pc.poll() is None
    once('armed.json')
    event('bootloader_requested')
    safe=False
    sent=False
    try:
        assert adb('reboot','bootloader').returncode==0
        limit=time.monotonic()+38
        while not fb() and time.monotonic()<limit:time.sleep(1)
        base['require_bootloader']()
        safe=True
        assert hashlib.sha256(img.read_bytes()).hexdigest()==target and pc.poll() is None
        event('bootloader_verified',product='houji')
        once('boot-attempt.json')
        safe=False
        sent=True
        t0=time.monotonic()
        result=call(['fastboot','-s',ser,'boot',str(img)],timeout=35)
        event('boot_result',rc=result.returncode,output=result.stdout)
        if result.returncode:
            safe='FAILED (remote:' in result.stdout and 'Booting' not in result.stdout
            raise RuntimeError('fastboot error')
        with (dest/'events.jsonl').open() as stream:
            while pc.poll() is None and time.monotonic()-t0<325:
                pos=stream.tell()
                line=stream.readline()
                if not line.endswith('\n'):
                    stream.seek(pos)
                    time.sleep(.25)
                    continue
                row=json.loads(line)
                why=safety_stop(row)
                if why:
                    event('end_channel',reason=why,row=row)
                    break
                if row['event'] in ('hello_replied','ack_stats'):
                    print(line.strip(),flush=True)
    except Exception as exc:
        event('stopped',detail=repr(exc))
    finally:
        if pc.poll() is None:
            try:pc.wait(timeout=.5)
            except subprocess.TimeoutExpired:pc.terminate();pc.wait(timeout=5)
        event('collector_stopped',rc=pc.returncode)
    if safe:
        base['require_bootloader']()
        event('unsent_or_refused_return',rc=call(['fastboot','-s',ser,'reboot'],timeout=10).returncode)
    event('passive_recovery_check')
    end=(t0+435 if sent else time.monotonic()+110)
    seen=False
    while time.monotonic()<end:
        try:
            state=adb('get-state')
            if state.returncode==0 and state.stdout.strip()=='device':
                if not seen:event('adb_returned');seen=True
                if prop('ro.product.device')=='houji' and prop('sys.boot_completed')=='1':
                    post=bootid()
                    if post!=initial:
                        event('android_recovered',boot_completed=1,product='houji',post_boot_id_hash=post)
                        return
        except subprocess.TimeoutExpired:pass
        time.sleep(4)
    event('recovery_unconfirmed')
    raise RuntimeError('Android recovery unconfirmed')

if __name__=='__main__':
    assert not any((dest/n).exists() for n in ['armed.json','boot-attempt.json','timeline.jsonl','events.jsonl','status.jsonl','io.jsonl'])
    initial=verify()
    with (dest/'stdout.log').open('x') as stdout,(dest/'stderr.log').open('x') as stderr:
        args=[sys.executable,'-B','-u',here/'host/collect.py','auto','--seconds','360','--events',dest/'events.jsonl','--io-trace',dest/'io.jsonl','--status-trace',dest/'status.jsonl']
        pc=subprocess.Popen(args,stdout=stdout,stderr=stderr,creationflags=subprocess.CREATE_NO_WINDOW)
        try:supervise(pc,initial)
        finally:
            if pc.poll() is None:pc.terminate();pc.wait(timeout=5)
