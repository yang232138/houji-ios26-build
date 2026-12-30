"""Read-only CDC host tests. Requires local protected capture, not a connected board."""
import io
from pathlib import Path
import zlib
from gpt_archive import receive, digest, stock, manifest, require
from gpt_prefix import recover
from gpt_offline import capture, audit, simulation, post_deployment_check


def check(raw,old,nonce,fixture):
    def refuse(fn,*args):
        try:fn(*args)
        except ValueError:return
        raise AssertionError('host gate accepted bad input')
    actual,initial,facts=recover(raw,nonce,old)
    assert facts['live_manifest_sha256_match'] and not facts['complete_raw_replay']
    require(facts['prefix_bytes']+facts['restored_bytes']==len(actual),'length disagreement')
    refuse(receive,raw,nonce)
    lines=raw.splitlines()
    def change(pattern):
        rows=list(lines)
        i=next(index for index,l in enumerate(rows)if pattern in l)
        body=rows[i].rpartition(b' *')[0]
        off=body.index(pattern)+len(pattern)
        body=body[:off]+(b'0' if body[off]==49 else b'1')+body[off+1:]
        rows[i]=body+b' *%08x'%zlib.crc32(body)
        return b'\n'.join(rows)+b'\n'
    cases = [change(b' index=180 hex='),change(b' index=192 hex='),change(b' index=197 hex='),
                b'\n'.join(lines[:220])+b'\n',change(b' sha256='),change(b'pieces=224 sha256='),
                b'\n'.join(lines[:106])+b'\n',raw[:-1],raw+lines[-1]+b'\n']
    for err in cases:
        refuse(recover,err,nonce,old)
    refuse(recover,raw,nonce,dict(old,backup='0'*64))
    class Replay(io.BytesIO):
        @property
        def in_waiting(self):return len(self.getbuffer())-self.tell()
    for width in (1,7,511,2048,4096):
        class Cut(Replay):
            @property
            def in_waiting(self):return min(width-1,super().in_waiting)
        wire=io.BytesIO()
        rebuilt=capture(Cut(fixture),wire,lambda:100)
        assert len(rebuilt)>65536 and len(receive(rebuilt,0x2468)[0])==28672
        assert rebuilt==wire.getvalue()
    forecast,proof=audit(actual,old)
    frozen,checkpeer=stock(actual,old)
    assert not manifest(actual,old,'probe')['enabled']
    config=simulation(actual,old)
    assert not post_deployment_check(forecast,config)['boot_allowed']
    for field in ('disk','guid','type','first','last','table_sha256','primary_sha256','backup_sha256','pair_sha256','approved'):
        refuse(post_deployment_check,forecast,dict(config,**{field:'changed'}))
    refuse(post_deployment_check,actual,config)
    refuse(manifest,actual,old,'deploy')
    assert sorted(proof['protected_entries'])==list(range(1,33))+[34]
    return dict(protected=len(proof['protected_entries']),revision_pins_sealed=True,offline_full_replay=True,
                negative_identity=12,negative_prefix=len(cases)+1,negative_transport=1,
                host_buffer_sizes=[1,7,511,2048,4096],real_probe_stopped=True,
                md4_registration_enabled=False,handset_data_writes=False,
                trial_candidate_is_synthetic=True,no_device_backend=True)
if __name__=='__main__':
    import json,sys
    assert __debug__
    private,boot,test=map(Path,sys.argv[1:])
    print(json.dumps(check((private/'raw-cdc.bin').read_bytes(),
        json.loads((private/'pin.json').read_bytes()),json.loads(boot.read_bytes())['nonce'],test.read_bytes()),indent=2))
