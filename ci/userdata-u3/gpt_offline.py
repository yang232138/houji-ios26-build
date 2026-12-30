"""Local 4Kn snapshot gate for U3.1.1. No block device support."""
from pathlib import Path
from gpt_archive import receive, B, N, stock, parse, plan, digest, require, label, layout

# One replay of 224 single records plus 2 manifests, 2 seals, summary and diagnostics.
MAX_STREAM = 262144
def capture(port, file, remaining):
    """An already established CDC IN stream. Stop once both rounds end."""
    require(file.tell()==0 and remaining()>0, 'fresh capture expected')
    raw = bytearray()
    while remaining()>0 and len(raw)<MAX_STREAM:
        first = port.read(1)
        if not first:
            continue
        n = min(port.in_waiting, 4096, MAX_STREAM-len(raw)-1)
        chunk = first + (port.read(n) if n else b'')
        require(len(chunk)<=MAX_STREAM-len(raw) and file.write(chunk)==len(chunk), 'short save')
        raw.extend(chunk)
        if b' sealed round=1 pieces=224 *' in raw[-4608:] and raw.endswith(b'\n'):
            break
    file.flush()
    return bytes(raw)


def sealed_pair(source,nonce,previous):
    """Never use partial bytes as a complete physical round."""
    require(isinstance(source,Path) and source.is_file() and not source.is_symlink() and
            source.stat().st_size<=MAX_STREAM, 'expected capture file')
    raw=source.read_bytes()
    all_blocks,_,facts=receive(raw,nonce)
    stock(all_blocks,previous)
    return all_blocks,facts


def audit(primary,reference):
    before,peer=stock(primary,reference)
    draft,model=plan(primary,reference)
    preserved=[]
    for num,entry in before['entries'].items():
        other=model['entries'][num]
        if num!=33:
            require(entry==other, 'protected')
            preserved.append(num)
    require(before['entries'][34]['name']=='super_ext' and 34 in preserved,'super_ext')
    require(primary[:B]==draft[:B]and before['disk']==model['disk'],'parent')
    for n in (0,1):
        m=bytearray(primary)
        m[2*B+n*2*B+33*128+48]^=1
        try: parse(bytes(m))
        except ValueError:continue
        raise ValueError("damaged backup or primary accepted")
    return draft,dict(rehearsal_only=True,protected_entries=preserved,free_slots=before['vacant'],
                      unallocated=before['unallocated'],disk_identity=True,entry=next(v['slot'] for v in model['entries'].values() if v['name']==label),
                      pmbr_preserved=True,post_install_guid=None,root_switch=False)


def post_deployment_check(disk,receipt):
    """Dry contract only. The U3.1 read adapter remains sealed."""
    parts,peer=parse(disk)
    candidates=[x for x in parts['entries'].values() if x['name']==label]
    require(len(candidates)==1,"unique dedicated name required")
    e=candidates[0]
    user=parts['entries'][33]
    require(e['slot']>34 and e['first']%256==0 and e['first']==user['last']+1
            and e['last']-e['first']+1==layout.SIZE and not e["attrs"],"dedicated geometry")
    require(user['name']=="userdata" and user['first']==layout.A and
            e['last']<=layout.Z and parts['entries'][34]['name']=='super_ext' and
            parts['entries'][34]['first']==layout.Z+1 and parts['entries'][34]['last']==N-6,'guard')
    require(receipt.get("approved") is False and receipt.get('kind')=='simulation','no production provisioning in this phase')
    require(digest(disk)==receipt['pair_sha256'] and digest(disk[B:B*2])==receipt['primary_sha256'] and
            digest(disk[6*B:])==receipt['backup_sha256'] and digest(disk[2*B:4*B])==receipt['table_sha256'],'receipt')
    require(receipt['disk']==parts['disk']==peer['disk'] and e['guid']==receipt['guid'] and
            e['type']==receipt['type'] and e['first']==receipt['first'] and e['last']==receipt['last'],'wrong identity')
    return {'layout_match':True, 'boot_allowed':False,'pins':None,'device_write':False}


def simulation(data,reference):
    draft,proof=audit(data,reference)
    table,_=parse(draft)
    e=table['entries'][proof['entry']]
    return dict(kind='simulation',approved=False,pins=None,disk=table['disk'],guid=e['guid'],type=e['type'],
            first=e['first'],last=e['last'],pair_sha256=digest(draft),primary_sha256=digest(draft[B:B*2]),
            backup_sha256=digest(draft[6*B:]),table_sha256=digest(draft[2*B:4*B]),root_enabled=False)
