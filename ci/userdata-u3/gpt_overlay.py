"""Apply to the U2.3 discovery probe. One extra PMBR read after the repeat."""
import sys
from pathlib import Path
from shutil import copyfile

here = Path(__file__).resolve().parent

def edit(p, a, b):
    src = p.read_text()
    if src.count(a) != 1:
        raise ValueError((p.name, a))
    p.write_text(src.replace(a,b))


def apply(u):
    policy=u/'U2Discovery.h'
    edit(policy, 'Copy, Repeat };','Copy, Repeat, Protective };')
    anchor='const uint32_t lba = big32(cdb + 2);'
    edit(policy,anchor,anchor+'''
        if (op == Protective) return !lba && cdb[8] == 1;''')
    probe=u/'U2Probe.inc'
    edit(probe,'static const char *u2Probe()', '''#include "U311Export.inc"
static const char *u2Probe()''')
    # GPT discovery is closed here. The remaining work is entirely CDC TX.
    edit(probe,'    return "pass";','''    if (!u23UsbOk || gHost.poisoned || !cacheDmaObserved()) return "pmbr-pre";
    u2Gate.expected = Protective;
    IOReturn pmbr = hostRead4k(0,0,1,u2Repeat);
    u2Gate.expected = Closed;
    if (pmbr || gHost.poisoned || !cacheDmaObserved()) return "pmbr-io";
    return "pass";''')
    edit(probe,'    // A short, bounded replay','''    if (!strcmp(result,"pass")) u311Export();
    // A short, bounded replay''')
    (u/'U311Export.inc').write_text((here/'U311Export.inc').read_text())
if __name__=='__main__':
    apply(Path(sys.argv[1])/'iokit/Kernel/houji-ufs-root')
