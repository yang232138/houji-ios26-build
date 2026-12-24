"""Map the A4.5 usermanagerd userabort return addresses.

Runtime vs unslid choice is constrained by the ARM64 disassembly:
0x102d4ec4c-0x2d30000=0x10001ec4c is the return address after
`bl _abort_with_reason` at 0x10001ec48, and 0x102d86df8-0x2d30000=
0x100056df8 is the return after `bl 0x10001e458` at 0x100056df4.
"""
from pathlib import Path
import json,re,runpy,contextlib,io

P=Path(__file__).resolve().parents[2]; D=P/'outputs/resource-a45'; W=P/'work/a45'
frames=json.loads((D/'all-frames.json').read_text())['frames']
v1=[f['text'] for f in frames if f['text'].startswith('V1E u,')][0].split(',')
raws=[int(x,16) for x in [f['text'] for f in frames if f['text'].startswith('V2E u,')][0].split(',')[2:]]
slide=int(v1[2],16); assert slide==0xf2fc000 and int(v1[3])==len(raws)==5 and raws[-1]==0

# Build instruction index from llvm-objdump output (rewritten from the original
# usermanagerd, not from the candidate image; the executable is unchanged).
dis=(W/'um.disasm.txt').read_text(errors='ignore').splitlines()
ins={}
for line in dis:
    m=re.match(r'\s*([0-9a-f]+):\s*(.*)',line)
    if m: ins[int(m.group(1),16)]=m.group(2).strip()
um_slide=0x2d30000
u1=(raws[1]-um_slide)&0xfffffffff
u2=(raws[2]-um_slide)&0xfffffffff
u3=(raws[3]-um_slide)&0xfffffffff
u3raw=raws[3]-slide
assert u1==0x10001ec4c and u2==0x100056df8 and u3==0x100418c1c
assert '_abort_with_reason' in ins.get(u1-4,''),ins.get(u1-4)
assert ins[u2-4].startswith('bl\t0x10001e458'),ins[u2-4]
assert ins.get(u3) is None  # outside executable mapping
assert ins[u1-4].endswith('_abort_with_reason')

# The libsystem_kernel frame must use the recorded shared-cache slide.
cache_u=(raws[0]-slide)&0xfffffffff
with contextlib.redirect_stdout(io.StringIO()):
    ns=runpy.run_path(str(P/'work/a44/symbolize_abort.py'))
mod=ns['module_for'](cache_u)

result={
 'source':'A4.5 V1E/V2E userabort records, PID 8 (first usermanagerd exit; exit-hook user_abort_trace)',
 'runtime_addresses_after_pac_mask':[hex(x) for x in raws],
 'shared_cache_slide':hex(slide),
 'usermanagerd_slide':hex(um_slide),
 'slide_derivation':'0x102d4ec4c - 0x10001ec4c = 0x2d30000 is 0x4000-aligned and maps the two inner usermanagerd addresses into executable code; independent call-site literals confirm it.',
 'frames':[
   {'index':0,'normalized_unslid':hex(cache_u),'module':mod['path'],'module_uuid':mod['uuid'],
    'offset':hex(cache_u-mod['base']),
    'symbol':'libsystem_kernel function at this address (LC_SYMTAB name is <redacted>); preceding bytes decode as pacibsp/sub/stp function prologue'},
   {'index':1,'runtime':'0x102d4ec4c','normalized_unslid':hex(u1),'module':'/usr/libexec/usermanagerd',
    'function_start':hex(0x10001e458),'offset_in_function':hex(u1-0x10001e458),
    'return_after_call_at':hex(u1-4),'call_instruction':ins[u1-4],
    'caller_function_literals':['Loaded persona manifest','Persona state: %@','Found nextsession bag with previous uid %d, next uid %d. Restarting user switch...','Failed to load persona manifest: %{darwin.errno}d','Daemon failed to load persona manifest.'],
    'abort_reason_registers':{'w0':'2','w1':'6','x2':'address of literal "Daemon failed to load persona manifest."','x3':'0'},
    'meaning':'The caller prepared abort_with_reason with the manifest-failure message and called it; this return address is immediately after the call.'},
   {'index':2,'runtime':'0x102d86df8','normalized_unslid':hex(u2),'module':'/usr/libexec/usermanagerd',
    'function_start':hex(0x100056ae0),'offset_in_function':hex(u2-0x100056ae0),
    'return_after_call_at':hex(u2-4),'call_instruction':ins[u2-4],
    'nearby_literals':['Starting usermanagerd...','USERMANAGERD SESSION SETUP DONE','STARTING EARLYBOOT SETUP','DONE EARLYBOOT SETUP'],
    'meaning':'The session-setup/main-side caller returned after the function at 0x10001e458 (which contains the manifest abort).'},
   {'index':3,'runtime':hex(raws[3]),'after_usermanagerd_slide':hex(u3),'status':'no mapping in usermanagerd executable segments; not treated as a code symbol',
    'note':'The frame-pointer walk produced this extra word after the two confirmed code return addresses; the final word is 0 (walk terminator).'},
   {'index':4,'value':'0x0','status':'frame-walk terminator, not an address'}],
 'lsd_first_abort_saved_stack': {
    'note':'The corresponding TL6 line was captured: userabort_saved: lsd[14] x20=0x1010727e0 x19=0x1010719a0. No userabort_str/userabort_detail T line reached the host before the 540-character budget was exhausted at partial TE4, so the container error text/domain/code remain unconfirmed.',
    'raw_x20_pointer':'0x1010727e0','raw_x19_value':'0x1010719a0'},
 'limits':'The first two usermanagerd frames are independently confirmed by the call instruction and the manifest-failure literal. The third frame is unresolved. The exact manifest path/errno, and all lsd container error fields, remain unknown.'
}
(D/'usermanagerd-stack.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps(result,indent=2))
