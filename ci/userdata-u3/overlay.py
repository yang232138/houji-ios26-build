"""Apply after U2.3. Stock media still follows the original U2.3 gate."""
import sys
from pathlib import Path
from shutil import copyfile

here = Path(__file__).resolve().parent

def edit(p, a, b):
    src = p.read_text()
    if src.count(a) != 1:
        raise ValueError((p.name, a))
    p.write_text(src.replace(a,b))

def apply(u, md):
    for name in ('RootWindow.h','Bind.inc'):
        copyfile(here/name,u/name)
    policy=u/'U2Discovery.h'
    edit(policy,'Copy, Repeat };','Copy, Repeat, RootPage };')
    edit(policy,'uint32_t table;', '''uint32_t table;
    uint32_t rootFirst = 0, target = 0;''')
    anchor='const uint32_t lba = big32(cdb + 2);'
    edit(policy,anchor,anchor+'''
        if (op == RootPage)
            return rootFirst >= 2260480 + 6291712 &&
                   uint64_t(rootFirst) + 8388608 <= 61427707 &&
                   lba == target && cdb[8] == 1 && lba >= rootFirst && lba-rootFirst < 8388608;''')
    edit(u/'HoujiUfsRead.cpp', '#include "U2Probe.inc"', 'extern "C" dev_t           mdevlookup(int devid);\n#include "U2Probe.inc"')
    pre=u/'U2Probe.inc'
    edit(pre,'static const char *u2Probe()', '''#include "Bind.inc"
static int u31Mode;
static const char *u2Probe()''')
    edit(pre,'if (houjiStockGptError(m.header, m.entries))',
         'if (!u31Mode && houjiStockGptError(m.header, m.entries))')
    edit(pre,'    bool admitted = gCacheReadOnly', '''    PE_parse_boot_argn("houji_u31", &u31Mode, sizeof(u31Mode));
    if (u31Mode && u31Mode != 1) return;
    bool admitted = gCacheReadOnly''')
    edit(pre,'    const char *result = u2Probe();', '''    const char *result = u2Probe();
    if (u31Mode && !strcmp(result,"pass") && u23UsbOk) {
        result = u31Publish();
        if (u31Root.online) {
            u2Emit(result);
            return;
        }
    }''')
    # Memdev has a write-open flag but nonlinear backing does not set it.
    # md4 is exclusively reserved at single-CPU early attach, before devfs.
    anchor='mdev[devid].mdContext = context;'
    edit(md,anchor,anchor+'\n\tif (devid == 4 && ops) mdev[devid].mdFlags |= mdRO;')

if __name__=='__main__':
    root=Path(sys.argv[1])
    apply(root/'iokit/Kernel/houji-ufs-root',root/'bsd/dev/memdev.c')
